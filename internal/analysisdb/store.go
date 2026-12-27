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
	"time"

	"github.com/sollor525/security-platform/internal/analytics"
	"github.com/sollor525/security-platform/internal/strictjson"
)

const (
	table       = "default.security_platform_analysis_v1"
	maxInputs   = analytics.MaxObservations // 单域本次发布最多 65536 份输入，事件另占行。
	maxSnapshot = 192 << 20                 // 计算后的脱敏明细上限为 192 MiB，不含重复投递。
	maxChunk    = 16 << 20                  // 封装成 JSONEachRow 后每批最多 16 MiB。

	// 参数均由 ClickHouse 按指定类型绑定，语句和标识符不可由调用方指定。
	scopeWhere = `enterprise={enterprise:String} AND domain={domain:String} AND batch={batch:String}`

	// 完全相同的行先去重。同键改写的两行仍在，逐键摘要和预期不符时整版不可见。
	logicalRows = `SELECT DISTINCT kind, row_id, payload FROM ` + table + ` WHERE ` + scopeWhere
	sealSQL     = `countIf(kind != 'm') AS count,
        lower(hex(SHA256(arrayStringConcat(arraySort(groupArray(lower(hex(SHA256(concat(kind,row_id,payload)))))))))) AS digest`
)

var errScope = errors.New("分析范围或写入编号无效")

// params 只在范围检查通过后调用。每次返回独立副本，供单条请求添加超时和查询条件。
func (s Scope) params() url.Values {
	return url.Values{"param_enterprise": {s.Enterprise}, "param_domain": {s.Domain}, "param_batch": {s.Batch}}
}

// Init 创建或检查受控单表，不修改已有表。列、引擎或排序不符时停止初始化，不使用其他存储替代。
func (c *Client) Init(ctx context.Context) error {
	const ddl = `CREATE TABLE IF NOT EXISTS ` + table + ` (
        enterprise String, domain String, batch String,
        kind String, row_id String, payload String
    ) ENGINE=MergeTree ORDER BY (enterprise, domain, batch, kind, row_id)`
	if _, err := c.request(ctx, []byte(ddl), nil, false); err != nil {
		return err
	}
	// IF NOT EXISTS 会接受任意同名表。发布前核实当前角色所见的表结构，避免未持久化或被自动合并的明细进入清单。
	const check = `SELECT toUInt8(
        (SELECT count() FROM system.tables WHERE concat(database,'.',name)='` + table + `'
            AND engine='MergeTree' AND sorting_key='enterprise, domain, batch, kind, row_id' AND partition_key='')=1
        AND (SELECT count()=6 AND countIf(name IN ('enterprise','domain','batch','kind','row_id','payload')
            AND type='String' AND default_kind='')=6 FROM system.columns WHERE concat(database,'.',table)='` + table + `')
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
	Enterprise string `json:"enterprise"` // 管理库核实的企业。
	Domain     string `json:"domain"`     // 单次计算所属的观察域。
	Batch      string `json:"batch"`      // 独立于业务编号的发布尝试。
	Kind       string `json:"kind"`       // t 事务，a 告警，i 事件，m 版本存在标记。
	ID         string `json:"row_id"`     // 类别内唯一逻辑号，标记使用写入号。
	Payload    string `json:"payload"`    // 以固定结构序列化的完整脱敏明细，同时作为逐行核对依据。
}

// prepare 固定此次写入的字节和预期摘要。调用方只传同一范围内由关联模块产生的结果。
func prepare(scope Scope, snapshot analytics.Snapshot) ([]record, Seal, error) {
	if !scope.valid() {
		return nil, Seal{}, errScope
	}
	count := len(snapshot.Transactions) + len(snapshot.Alerts) + len(snapshot.Incidents)
	if len(snapshot.Transactions)+len(snapshot.Alerts) > maxInputs || len(snapshot.Incidents) > len(snapshot.Alerts) {
		return nil, Seal{}, ErrBudget
	}
	rows := make([]record, 0, count+1)
	digests := make([]string, 0, count+1)
	seen := make(map[string]bool, count+1)
	size := 0

	// 每个逻辑号只有一份最终结果。先核对完全部行和总量，拒绝在超预算时发出前半版。
	add := func(kind, id string, value any) error {
		if kind != "m" && !digestID.MatchString(id) || seen[kind+id] {
			return ErrMismatch
		}
		seen[kind+id] = true
		payload, err := json.Marshal(value)
		if err != nil {
			return err
		}
		size += len(payload)
		if size > maxSnapshot || len(payload) > maxChunk {
			return ErrBudget
		}
		rows = append(rows, record{scope.Enterprise, scope.Domain, scope.Batch, kind, id, string(payload)})
		// 类别为一个字节，行号固定宽度。对行摘要排序后再整体计算，输入次序不影响结果。
		digest := sha256.Sum256(append([]byte(kind+id), payload...))
		// 用固定 64 字符的十六进制摘要拼接，避免数据库转换定长二进制时抹去末尾的零字节。
		digests = append(digests, hex.EncodeToString(digest[:]))
		return nil
	}
	// 空版本也写标记。丢表、误清理或错误的批次编号不能返回看似完整的空结果。
	if err := add("m", scope.Batch, scope); err != nil {
		return nil, Seal{}, err
	}
	for i := range snapshot.Transactions {
		row := &snapshot.Transactions[i]
		if err := add("t", row.ID, row); err != nil {
			return nil, Seal{}, err
		}
	}
	for i := range snapshot.Alerts {
		row := &snapshot.Alerts[i]
		if err := add("a", row.ID, row); err != nil {
			return nil, Seal{}, err
		}
	}
	for i := range snapshot.Incidents {
		row := &snapshot.Incidents[i]
		if err := add("i", row.ID, row); err != nil {
			return nil, Seal{}, err
		}
	}
	slices.Sort(digests)
	sum := sha256.New()
	for _, digest := range digests {
		sum.Write([]byte(digest))
	}
	return rows, Seal{Count: count, Digest: hex.EncodeToString(sum.Sum(nil))}, nil
}

// Write 分批写入一次独立计算的结果，必须通过整版核对才能由调用方提交发布清单。
// 中途失败不发布。恢复方可用相同输入和写入号重试，或用新的写入号重新计算。
func (c *Client) Write(ctx context.Context, scope Scope, snapshot analytics.Snapshot) (Seal, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rows, expected, err := prepare(scope, snapshot)
	if err != nil {
		return Seal{}, err
	}
	const insert = "INSERT INTO " + table + " (enterprise,domain,batch,kind,row_id,payload) FORMAT JSONEachRow\n"
	var buf bytes.Buffer
	buf.WriteString(insert)
	// 仅在单批通过同步确认后复用缓冲区。服务端没有可靠应答时由最后的整版核对裁决。
	flush := func() error {
		_, err := c.request(ctx, buf.Bytes(), url.Values{"async_insert": {"0"}, "input_format_skip_unknown_fields": {"0"}}, false)
		if err == nil {
			buf.Reset()
			buf.WriteString(insert)
		}
		return err
	}
	for _, row := range rows {
		b, err := json.Marshal(row)
		if err != nil {
			return Seal{}, err
		}
		if len(insert)+len(b)+1 > maxChunk {
			return Seal{}, ErrBudget
		}
		if buf.Len()+len(b)+1 > maxChunk {
			if err := flush(); err != nil {
				return Seal{}, err
			}
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	writeErr := flush()
	if writeErr != nil {
		var transport *requestError
		if !errors.As(writeErr, &transport) || transport.status != 0 {
			return Seal{}, writeErr
		}
	}
	// 最后一批可能已提交而响应丢失，须在同一总限时内核实恰好是预期的逻辑行集合。
	actual, err := c.readSeal(ctx, scope)
	if err != nil {
		return Seal{}, errors.Join(writeErr, err)
	}
	if actual != expected {
		return Seal{}, errors.Join(writeErr, ErrMismatch)
	}
	return expected, nil
}

// readSeal 使用和报表相同的逻辑去重规则，核对标记、明细、事件和各自内容。
func (c *Client) readSeal(ctx context.Context, scope Scope) (Seal, error) {
	const sql = "SELECT " + sealSQL + " FROM (" + logicalRows + ") FORMAT JSONEachRow"
	raw, err := c.request(ctx, []byte(sql), scope.params(), true)
	if err != nil {
		return Seal{}, err
	}
	var result Seal
	if decodeRow(raw, &result) != nil || !digestID.MatchString(result.Digest) {
		return Seal{}, errReply
	}
	return result, nil
}

// decodeRow 仅供固定的 Seal 和 report 读取单行结果。除拒绝重复和未知字段，还须防止缺列退成零值。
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

// Delete 仅供维护身份清除已解除引用且无保全要求的一次写入，先等变更完成，再核对没有残留行。
func (c *Client) Delete(ctx context.Context, scope Scope) error {
	if !scope.valid() {
		return errScope
	}
	params := scope.params()
	params.Set("mutations_sync", "1")
	_, err := c.request(ctx, []byte("ALTER TABLE "+table+" DELETE WHERE "+scopeWhere), params, false)
	if err != nil {
		return err
	}
	raw, err := c.request(ctx, []byte("SELECT count() FROM "+table+" WHERE "+scopeWhere+" FORMAT TabSeparated"), scope.params(), true)
	if err != nil {
		return err
	}
	if string(raw) != "0" {
		return ErrMismatch
	}
	return nil
}
