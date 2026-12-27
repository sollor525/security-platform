package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sollor525/security-platform/internal/access"
	"github.com/sollor525/security-platform/internal/analytics"
)

const (
	requestPart  = 1 // 请求侧，也用于只有单个修订的告警与映射。
	responsePart = 2 // 同一请求的响应可独立晚到或更正。
)

// Revision 保存收件时核定的原始身份和有效修订。原件清理后这些字段仍能拦住乱序旧件。
type Revision struct {
	Position      int64  // 本件在域内的首次收件位置，同时标记本次被完全替换的旧件。
	ObjectKey     string // 按来源、生产周期、观察点与原生号确定的摘要，企业和域在库中另限。
	Number        int64  // 来源提供的正整数修订。
	Parts         int    // 仍生效的请求位和响应位，0 表示已被更高修订覆盖。
	Withdrawn     bool   // 撤回占据对应位置，不把该位置的历史值带入重算。
	Kind          string // 同一映射号的类型不可更换，其余对象为空。
	MappingDigest []byte // 同一修订的映射须完全一致，忽略 JSON 字段顺序及交付号。
}

// revision 将已验证的受限对象转换为与分析引擎相同的分组。双侧撤回可被后续更高版本逐侧替代。
func revision(o analytics.Observation) (Revision, error) {
	r := Revision{ObjectKey: analytics.ObjectKey(o), Parts: requestPart}
	switch {
	case o.Transaction != nil:
		t := o.Transaction
		r.Number, r.Withdrawn = t.Revision, t.Withdrawn
		if !t.Withdrawn && t.Request == nil {
			r.Parts = 0
		}
		if t.Withdrawn || t.Response != nil {
			r.Parts |= responsePart
		}
	case o.Alert != nil:
		r.Number, r.Withdrawn = o.Alert.Revision, o.Alert.Withdrawn
	default:
		r.Number, r.Withdrawn, r.Kind = o.Mapping.Revision, o.Mapping.Withdrawn, o.Mapping.Kind
		raw, err := json.Marshal(o.Mapping)
		if err != nil {
			return Revision{}, err
		}
		hash := sha256.Sum256(raw)
		r.MappingDigest = hash[:]
	}
	return r, nil
}

// Advance 在来源锁和域锁内接收一个新交付号。当前侧失效与原件落库必须同事务完成，否则应整笔回滚。
func Advance(ctx context.Context, tx pgx.Tx, enterprise string, e Event) (Revision, error) {
	r, err := revision(e.observation(time.Time{}, 0))
	if err != nil {
		return Revision{}, err
	}
	// 同一修订不能同时撤回与生效。映射在相同修订内只允许完全相同的判断，不能通过过期解除约束。
	var conflict bool
	// 先在同一事务内取得连续位置。发现冲突时整笔收件回滚，不留下空位。
	err = tx.QueryRow(ctx, `UPDATE security_platform.analysis_domains SET position=position+1
        WHERE enterprise_id=$1 AND domain_id=$2 RETURNING position,EXISTS(SELECT 1 FROM security_platform.analysis_events
        WHERE enterprise_id=$1 AND domain_id=$2 AND object_key=$3 AND
        (mapping_kind<>$4 OR (object_revision=$5 AND (withdrawn<>$6 OR mapping_digest IS DISTINCT FROM $7::bytea))))`,
		enterprise, e.Domain, r.ObjectKey, r.Kind, r.Number, r.Withdrawn, r.MappingDigest).Scan(&r.Position, &conflict)
	if err != nil {
		return Revision{}, err
	}
	if conflict {
		return Revision{}, access.ErrConflict
	}
	// 一份原件可以同时带请求和响应。补交响应时保留原件的请求位，不能把整个旧件一并丢掉。
	_, err = tx.Exec(ctx, `UPDATE security_platform.analysis_events SET active_parts=active_parts & (~$5::int),
            superseded_position=CASE WHEN (active_parts & (~$5::int))=0 THEN $6::bigint END
        WHERE enterprise_id=$1 AND domain_id=$2 AND object_key=$3 AND object_revision<$4
        AND active_parts>0 AND (active_parts & $5::int)<>0`, enterprise, e.Domain, r.ObjectKey, r.Number, r.Parts, r.Position)
	if err != nil {
		return Revision{}, err
	}
	var higher, active int
	err = tx.QueryRow(ctx, `SELECT coalesce(bit_or(active_parts) FILTER (WHERE object_revision>$4),0),
        count(*) FILTER (WHERE NOT withdrawn AND online_until>statement_timestamp())
        FROM security_platform.analysis_events WHERE enterprise_id=$1 AND domain_id=$2 AND object_key=$3 AND active_parts>0`,
		enterprise, e.Domain, r.ObjectKey, r.Number).Scan(&higher, &active)
	if err != nil {
		return Revision{}, err
	}
	r.Parts &^= higher
	if r.Parts != 0 && !r.Withdrawn && active >= 64 {
		return Revision{}, access.ErrConflict
	}
	return r, nil
}

// keepParts 只在内存中移除已被替换的半边。原件、摘要和首次回执均保持不变。
func keepParts(o analytics.Observation, parts int) {
	if t := o.Transaction; t != nil {
		if parts&requestPart == 0 {
			t.Request = nil
		}
		if parts&responsePart == 0 {
			t.Response = nil
		}
	}
}
