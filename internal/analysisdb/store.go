package analysisdb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	table            = "default.security_platform_analysis_v2"
	legacyTable      = "default.security_platform_analysis_v1"
	maxInputs        = analytics.MaxObservations // 单域本次发布最多 65536 份输入，事件另占行。
	MaxSnapshotBytes = 192 << 20                 // 计算后的脱敏明细上限为 192 MiB，不含重复投递。
	maxChunk         = 16 << 20                  // 封装成 JSONEachRow 后每批最多 16 MiB。

	// 参数均由 ClickHouse 按指定类型绑定，语句和标识符不可由调用方指定。
	scopeWhere = `enterprise={enterprise:String} AND domain={domain:String} AND batch IN {batches:Array(String)}`
	insert     = "INSERT INTO " + table + " (enterprise,domain,batch,received_month,kind,row_id,payload) FORMAT JSONEachRow\n"
)

var errScope = errors.New("分析范围或写入编号无效")

// params 只在范围检查通过后调用。每次返回独立副本，供单条请求添加超时和查询条件。
func (s Scope) params() url.Values {
	return url.Values{"param_enterprise": {s.Enterprise}, "param_domain": {s.Domain}}
}

// Init 创建或检查按接收月分区的表，不迁移或改写旧表。列、引擎、分区或排序不符时拒绝初始化。
func (c *Client) Init(ctx context.Context) error {
	// 同一版本可能从多次写入中各取少量行。缩小稀疏索引间隔，避免读取大量相邻的历史片。
	const ddl = `CREATE TABLE IF NOT EXISTS ` + table + ` (
        enterprise String, domain String, batch String, received_month UInt32,
        kind String, row_id String, payload String
    ) ENGINE=MergeTree PARTITION BY received_month ORDER BY (enterprise, domain, batch, kind, row_id)
    SETTINGS index_granularity=128`
	if _, err := c.request(ctx, []byte(ddl), nil, false); err != nil {
		return err
	}
	// IF NOT EXISTS 会接受任意同名表。发布前核实当前角色所见的表结构，避免未持久化或被自动合并的明细进入清单。
	const check = `SELECT toUInt8(
        (SELECT count() FROM system.tables WHERE concat(database,'.',name)='` + table + `'
            AND engine='MergeTree' AND sorting_key='enterprise, domain, batch, kind, row_id' AND partition_key='received_month')=1
        AND (SELECT count()=7 AND countIf(name IN ('enterprise','domain','batch','kind','row_id','payload')
            AND type='String' AND default_kind='')=6
            AND countIf(name='received_month' AND type='UInt32' AND default_kind='')=1
            FROM system.columns WHERE concat(database,'.',table)='` + table + `')
    ) FORMAT TabSeparated`
	result, err := c.request(ctx, []byte(check), nil, true)
	if err != nil {
		return err
	}
	if string(result) != "1" {
		return errSchema
	}
	return nil
}

// record 保存一条已按受限字段序列化的分析结果。原始请求和来源凭据不得进入本表。
type record struct {
	Enterprise string `json:"enterprise"`     // 管理库核实的企业。
	Domain     string `json:"domain"`         // 单次计算所属的观察域。
	Batch      string `json:"batch"`          // 片号，由一个或多个已发布版本引用。
	Month      int    `json:"received_month"` // 首次接收的世界时年月，空片标记为零。
	Kind       string `json:"kind"`           // t 事务，a 告警，i 事件，m 片存在标记。
	ID         string `json:"row_id"`         // 类别内唯一逻辑号，标记使用片号。
	Payload    string `json:"payload"`        // 以固定结构序列化的完整脱敏明细，同时作为逐行核对依据。
}

// writeSet 在发送前累计全部新片的实际用量。仅由一次写入持有，不能并发复用。
type writeSet struct {
	rows   []record        // 按片排列的脱敏结果和存在标记。
	seen   map[string]bool // 逻辑键在本次写入中唯一，跨片重号也拒绝。
	size   int             // 已序列化的脱敏内容字节数，含标记。
	inputs int             // 事务和告警总行数，事件和标记另计。
}

// visitRows 按实际写入顺序逐行访问，包括空片也必须写入的标记。计量与落盘共用此顺序和内容。
func visitRows(scope Scope, snapshot analytics.Snapshot, add func(string, string, time.Time, any) error) error {
	for i := range snapshot.Transactions {
		row := &snapshot.Transactions[i]
		if err := add("t", row.ID, row.ReceivedAt, row); err != nil {
			return err
		}
	}
	for i := range snapshot.Alerts {
		row := &snapshot.Alerts[i]
		if err := add("a", row.ID, row.ReceivedAt, row); err != nil {
			return err
		}
	}
	for i := range snapshot.Incidents {
		row := &snapshot.Incidents[i]
		if err := add("i", row.ID, row.ReceivedAt, row); err != nil {
			return err
		}
	}
	return add("m", scope.Batch, time.Time{}, scope)
}

// PayloadBytes 按实际 JSON 内容计量单片字节，供发布前确定关联证据的可用空间。逐行释放，不保留编码副本。
func (piece Piece) PayloadBytes(scope Scope) (int, error) {
	scope.Batch = piece.Batch
	size := 0
	err := visitRows(scope, piece.Snapshot, func(_, _ string, _ time.Time, value any) error {
		b, err := json.Marshal(value)
		if err == nil {
			size += len(b)
		}
		return err
	})
	return size, err
}

// prepare 先校验一整片，生成与数据库核对的摘要。失败时调用方须丢弃整个写入集合。
func (w *writeSet) prepare(scope Scope, snapshot analytics.Snapshot) (Seal, error) {
	if !scope.valid() {
		return Seal{}, errScope
	}
	if len(snapshot.Transactions)+len(snapshot.Alerts) > maxInputs-w.inputs || len(snapshot.Incidents) > len(snapshot.Alerts) {
		return Seal{}, ErrBudget
	}
	w.inputs += len(snapshot.Transactions) + len(snapshot.Alerts)
	count := len(snapshot.Transactions) + len(snapshot.Alerts) + len(snapshot.Incidents)
	digests := make([]string, 0, count+1)
	earliest := 0
	// 月份以各行首次接收的世界时为准，不能随重试或查询时区改变。标记跟随本片最早的月份。
	add := func(kind, id string, at time.Time, value any) error {
		month := earliest
		if kind != "m" {
			at = at.UTC()
			if !digestID.MatchString(id) || w.seen[kind+id] || at.Year() < 2000 || at.Year() > 2099 {
				return ErrMismatch
			}
			w.seen[kind+id] = true
			month = at.Year()*100 + int(at.Month())
			if earliest == 0 || month < earliest {
				earliest = month
			}
		}
		payload, err := json.Marshal(value)
		if err != nil {
			return err
		}
		w.size += len(payload)
		if w.size > MaxSnapshotBytes || len(payload) > maxChunk {
			return ErrBudget
		}
		w.rows = append(w.rows, record{scope.Enterprise, scope.Domain, scope.Batch, month, kind, id, string(payload)})
		// 类别和逻辑号固定宽度，月份后加分隔符。摘要同时保护分区键，错月副本不能被去重掩盖。
		digest := sha256.Sum256(append([]byte(kind+id+strconv.Itoa(month)+":"), payload...))
		digests = append(digests, hex.EncodeToString(digest[:]))
		return nil
	}
	if err := visitRows(scope, snapshot, add); err != nil {
		return Seal{}, err
	}
	slices.Sort(digests)
	sum := sha256.New()
	for _, digest := range digests {
		sum.Write([]byte(digest))
	}
	return Seal{Count: count, Digest: hex.EncodeToString(sum.Sum(nil))}, nil
}

// Write 把版本号用作唯一的片号，写入并核对一份完整快照。
func (c *Client) Write(ctx context.Context, scope Scope, snapshot analytics.Snapshot) (Seal, error) {
	parts, err := c.WriteSegments(ctx, scope, []Piece{{scope.Batch, snapshot}})
	if err != nil {
		return Seal{}, err
	}
	return parts[0].Seal, nil
}

// WriteSegments 合并发送至多 MaxSegments 片新结果，返回顺序与输入一致。失败时不返回部分清单。
// 复用旧片时管理端还须用 CheckSegments 核实完整清单，才能发布新版本。
func (c *Client) WriteSegments(ctx context.Context, scope Scope, pieces []Piece) ([]Segment, error) {
	if !scope.valid() || len(pieces) == 0 {
		return nil, errScope
	}
	if len(pieces) > MaxSegments {
		return nil, ErrBudget
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	w := writeSet{seen: make(map[string]bool)}
	expected := make([]Segment, len(pieces))
	for i, piece := range pieces {
		// 标记绑定独立的片号，复用时不依赖最初的管理库版本号。
		seal, err := w.prepare(Scope{scope.Enterprise, scope.Domain, piece.Batch}, piece.Snapshot)
		if err != nil {
			return nil, err
		}
		expected[i] = Segment{piece.Batch, seal}
	}
	if _, err := segmentList(scope, expected); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString(insert)
	// 每个请求可包含多个片，避免每个小片都生成独立的数据文件。
	flush := func() error {
		_, err := c.request(ctx, buf.Bytes(), url.Values{"async_insert": {"0"}, "input_format_skip_unknown_fields": {"0"}}, false)
		if err == nil {
			buf.Reset()
			buf.WriteString(insert)
		}
		return err
	}
	for _, row := range w.rows {
		b, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		if len(insert)+len(b)+1 > maxChunk {
			return nil, ErrBudget
		}
		if buf.Len()+len(b)+1 > maxChunk {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	writeErr := flush()
	if writeErr != nil {
		var transport *requestError
		if !errors.As(writeErr, &transport) || transport.status != 0 {
			return nil, writeErr
		}
	}
	// 最后一批可能已提交而响应丢失，须在同一总限时内逐片核对原写入结果。
	if err := c.CheckSegments(ctx, scope, expected); err != nil {
		return nil, errors.Join(writeErr, err)
	}
	return expected, nil
}

// decodeRow 仅供核对和报表读取单行结果。除拒绝重复和未知字段，还须防止缺列退成零值。
func decodeRow(data []byte, target any) error {
	var fields map[string]json.RawMessage
	if strictjson.Decode(data, target) != nil || json.Unmarshal(data, &fields) != nil {
		return errReply
	}
	for _, field := range reflect.VisibleFields(reflect.TypeOf(target).Elem()) {
		if k := field.Tag.Get("json"); k != "" && fields[k] == nil {
			return errReply
		}
	}
	return nil
}

// Delete 仅供维护身份删除单片版本，以版本号作为片号。
func (c *Client) Delete(ctx context.Context, scope Scope) error {
	return c.DeleteSegments(ctx, scope, []string{scope.Batch})
}

// DeleteSegments 合并删除当前域的一组片，管理端须先锁定并确认没有构建中或已发布的引用。
func (c *Client) DeleteSegments(ctx context.Context, scope Scope, batches []string) error {
	return c.remove(ctx, table, scope, batches)
}

// DeleteLegacy 只清理升级前的单批旧表。旧表已不存在时无需清理，权限错误和其他失败均须保留待办。
func (c *Client) DeleteLegacy(ctx context.Context, scope Scope) error {
	err := c.remove(ctx, legacyTable, scope, []string{scope.Batch})
	var status *requestError
	if errors.As(err, &status) && status.code == 60 { // ClickHouse 的 UNKNOWN_TABLE。
		return nil
	}
	return err
}

// remove 只接受包内固定表名。同步等待变更并核对没有残留行，失败时允许按原范围重试。
func (c *Client) remove(ctx context.Context, name string, scope Scope, batches []string) error {
	list, err := batchList(scope, batches)
	if err != nil {
		return err
	}
	params := scope.params()
	params.Set("param_batches", list)
	params.Set("mutations_sync", "1")
	_, err = c.request(ctx, []byte("ALTER TABLE "+name+" DELETE WHERE "+scopeWhere), params, false)
	if err != nil {
		return err
	}
	params = scope.params()
	params.Set("param_batches", list)
	raw, err := c.request(ctx, []byte("SELECT count() FROM "+name+" WHERE "+scopeWhere+" FORMAT TabSeparated"), params, true)
	if err != nil {
		return err
	}
	if string(raw) != "0" {
		return ErrMismatch
	}
	return nil
}
