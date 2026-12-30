// Package recovery 在本地数据库上隔离旧快照，核对身份和未完任务，按阶段恢复服务。
package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sollor525/security-platform/internal/access"
)

// State 是一次恢复核对的最小清单，命令行只输出范围、数量、修订和摘要，不含原件和身份凭证。
type State struct {
	AnalysisDomains   int64            `json:"analysis_domains"`   // 有过分析配置的观察域数量，含已暂停的域。
	AnalysisOriginals int64            `json:"analysis_originals"` // 原始字节仍在管理库的分析件数，不代表当前允许查询。
	AnalysisHolds     int64            `json:"analysis_holds"`     // 保全中原件数，重建不改变保全工单。
	AnalysisBatches   int64            `json:"analysis_batches"`   // 清单数，含未完成、已发布和待清理。
	AnalysisLeases    int64            `json:"analysis_leases"`    // 尚未归还的处理权数量，含到期但未接管的任务。
	Bound             bool             `json:"bound"`              // 处理权是否同时匹配当前集群、库名和库对象。
	WriterID          string           `json:"writer_id"`          // 当前处理权的唯一编号，切换后必须重启进程。
	Mode              string           `json:"mode"`               // locked 隔离、read 受限查询、ingest 开放接入、open 开放后台。
	Revisions         map[string]int64 `json:"revisions"`          // 按企业号列出当前授权修订。
	Pending           int64            `json:"pending"`            // 待核验原件数，含已领取未完成的任务。
	Held              int64            `json:"held"`               // 等待人工复核的原件数，不会自动重新核验。
	Agreements        int64            `json:"agreements"`         // 已保存的产品能力声明版本数，含历史声明。
	ClosedEpochs      int64            `json:"closed_epochs"`      // 已封存的来源生产周期数。
	Notifications     int64            `json:"notifications"`      // 仍需送达或回查的本地与网络通知数。
	WebhookTargets    int64            `json:"webhook_targets"`    // 当前策略中登记的网络目标数，不能推断其在线或许可有效。
	Checkpoints       int64            `json:"checkpoints"`        // 产品分域断点数。
	Regional          int64            `json:"regional"`           // 区域计划修订数。
	Evidence          int64            `json:"evidence"`           // 已提交的资产和关系等台账历史条数。
	Reports           int64            `json:"reports"`            // 报告版本数，包括仍待审批的版本。
	Verified          bool             `json:"policies_replaced"`  // 每个企业都在隔离之后重新提交了完整策略。
	Digest            string           `json:"digest"`             // 以上字段、未决任务和来源位置的摘要，防止核对后继续变更。
}

// Change 由受信本地维护人员按当前清单明确提交。此入口不接受浏览器或机器令牌。
type Change struct {
	Step      string `json:"step"`      // freeze 隔离、read 开放查询、ingest 允许接入、open 开放后台、handover 正常换主。
	WriterID  string `json:"writer_id"` // 预期处理权编号，防止旧指令重用。
	Digest    string `json:"digest"`    // 刚核对过的清单摘要。
	Ticket    string `json:"ticket"`    // 本次变更的外部审批记录号。
	Confirmed bool   `json:"confirmed"` // 明确确认已核实现行授权、未决任务及来源位置。
}

var ticket = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")

// Inspect 在一个只读快照中采集清单。未绑定的还原库只允许核对和隔离，不开放业务。
func Inspect(ctx context.Context, pool *pgxpool.Pool) (State, error) {
	var state State
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		state, err = inspect(ctx, tx)
		return err
	})
	if err != nil {
		return State{}, err
	}
	return state, nil
}

// inspect 读取锁定状态中的任务和断点。按稳定编号逐行计算摘要，不将全部历史原文装入内存。
func inspect(ctx context.Context, tx pgx.Tx) (State, error) {
	var s State
	err := tx.QueryRow(ctx, `
        SELECT bound_database=current_database() AND cluster_id=(SELECT system_identifier FROM pg_catalog.pg_control_system())
            AND bound_oid=(SELECT oid FROM pg_database WHERE datname=current_database()),
            writer_id::text,mode,
            (SELECT coalesce(jsonb_object_agg(enterprise_id::text,revision),'{}'::jsonb) FROM security_platform.access_policies),
            (SELECT count(*) FROM security_platform.connector_jobs WHERE processing='pending'),
            (SELECT count(*) FROM security_platform.connector_jobs WHERE processing='held'),
            (SELECT count(*) FROM security_platform.connector_capabilities),
            (SELECT count(*) FROM security_platform.connector_closed_epochs),
            (SELECT count(*) FROM security_platform.operation_deliveries WHERE status IN ('pending','unknown')),
            (SELECT count(*) FROM security_platform.operation_domains d,
                jsonb_path_query(d.state,'$.policy.targets[*] ? (@.mode == "webhook")')),
            (SELECT count(*) FROM security_platform.connector_checkpoints),
            (SELECT count(*) FROM security_platform.regional_plans),
            (SELECT count(*) FROM security_platform.inventory_history),
            (SELECT count(*) FROM security_platform.report_revisions),
            (SELECT count(*) FROM security_platform.analysis_domains),
            (SELECT count(*) FROM security_platform.analysis_events WHERE original IS NOT NULL),
            (SELECT count(*) FROM security_platform.analysis_events WHERE hold_ticket IS NOT NULL),
            (SELECT count(*) FROM security_platform.analysis_batches),
            (SELECT count(*) FROM security_platform.analysis_domains WHERE lease IS NOT NULL),
            NOT EXISTS (SELECT 1 FROM jsonb_each_text(quarantined_revisions) old
                LEFT JOIN security_platform.access_policies p ON p.enterprise_id=old.key::uuid
                WHERE p.revision IS NULL OR p.revision<=old.value::bigint)
        FROM security_platform.service_control WHERE singleton`).Scan(&s.Bound, &s.WriterID, &s.Mode, &s.Revisions,
		&s.Pending, &s.Held, &s.Agreements, &s.ClosedEpochs, &s.Notifications, &s.WebhookTargets, &s.Checkpoints, &s.Regional, &s.Evidence, &s.Reports,
		&s.AnalysisDomains, &s.AnalysisOriginals, &s.AnalysisHolds, &s.AnalysisBatches, &s.AnalysisLeases, &s.Verified)
	if err != nil {
		return State{}, err
	}
	hash := sha256.New()
	if err := json.NewEncoder(hash).Encode(s); err != nil {
		return State{}, err
	}
	rows, err := tx.Query(ctx, `
        SELECT item FROM (
            SELECT jsonb_build_array('job',receipt_id,processing,attempts,reason)::text item FROM security_platform.connector_jobs
                WHERE processing IN ('pending','held')
            UNION ALL SELECT jsonb_build_array('analysis',enterprise_id,domain_id,revision,position,published,
                current_batch,lease,settings)::text FROM security_platform.analysis_domains
                JOIN security_platform.analysis_policies USING(enterprise_id,domain_id,revision)
            UNION ALL SELECT jsonb_build_array('permission',enterprise_id,domain_id,revision,instance_id,sensor,source_revision,
                sync_progress,extract(epoch FROM sync_received_at))::text
                FROM security_platform.analysis_agreements
            UNION ALL SELECT jsonb_build_array('observation',enterprise_id,domain_id,receipt_id,first_position,changed_position,
                object_key,related_keys,object_revision,active_parts,superseded_position,withdrawn,encode(digest,'hex'),original IS NOT NULL,hold_ticket,
                extract(epoch FROM expires_at))::text FROM security_platform.analysis_events
            UNION ALL SELECT jsonb_build_array('batch',enterprise_id,domain_id,batch_id,position,writer_id,cleanup_owner,phase,
                segments,input_summary,rebuilt_count,seal,encode(scope_hash,'hex'))::text FROM security_platform.analysis_batches
            UNION ALL SELECT jsonb_build_array('dependency',enterprise_id,domain_id,dependency,segment_id)::text
                FROM security_platform.analysis_dependencies
            UNION ALL SELECT jsonb_build_array('agreement',enterprise_id,instance_id,revision,access_revision,
                product_version,domains,max_body_bytes,replay_seconds)::text FROM security_platform.connector_capabilities
            UNION ALL SELECT jsonb_build_array('closed',enterprise_id,instance_id,source_epoch)::text
                FROM security_platform.connector_closed_epochs
            UNION ALL SELECT jsonb_build_array('case',enterprise_id,domain_id,max(sequence))::text
                FROM security_platform.operation_history GROUP BY enterprise_id,domain_id
            UNION ALL SELECT jsonb_build_array('knowledge',enterprise_id,domain_id,max(revision))::text
                FROM security_platform.assistant_catalog GROUP BY enterprise_id,domain_id
            UNION ALL SELECT jsonb_build_array('report',enterprise_id,report_id,revision,status,encode(digest,'hex'))::text
                FROM security_platform.report_revisions
            UNION ALL SELECT jsonb_build_array('notice',d.delivery_id,d.status,d.attempts,d.revision,
                d.webhook_sha256,d.webhook_access_revision,d.webhook_revoked,a.result)::text
                FROM security_platform.operation_deliveries d LEFT JOIN security_platform.operation_attempts a
                    ON a.delivery_id=d.delivery_id AND a.attempt=d.attempts
                WHERE d.status IN ('pending','unknown')
            UNION ALL SELECT jsonb_build_array('page',enterprise_id,instance_id,domain_id,source_epoch,
                database_id,snapshot,page_cursor,next_cursor,encode(page_digest,'hex'))::text FROM security_platform.connector_checkpoints
            UNION ALL SELECT jsonb_build_array('regional',enterprise_id,domain_id,lease,collector_id,source_revision,last_sequence)::text
                FROM security_platform.regional_plans
            UNION ALL SELECT jsonb_build_array('domain',enterprise_id,domain_id,version)::text FROM security_platform.connector_versions
        ) records ORDER BY item COLLATE "C"`)
	if err != nil {
		return State{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			return State{}, err
		}
		hash.Write([]byte(row + "\n"))
	}
	if err := rows.Err(); err != nil {
		return State{}, err
	}
	s.Digest = hex.EncodeToString(hash.Sum(nil))
	return s, nil
}

// transition 不允许跳过受限查阅和接入核对，正常换主只更换处理权，不重置已确认的业务状态。
func transition(s State, c Change) (string, error) {
	if !c.Confirmed || !ticket.MatchString(c.Ticket) {
		return "", access.ErrInvalid
	}
	if c.WriterID != s.WriterID || c.Digest != s.Digest {
		return "", access.ErrConflict
	}
	switch c.Step {
	case "freeze":
		return "locked", nil
	case "handover":
		if s.Bound && s.Mode == "open" {
			return "open", nil
		}
	case "read", "ingest", "open":
		if s.Bound && s.Verified && (s.Mode == "locked" && c.Step == "read" || s.Mode == "read" && c.Step == "ingest" || s.Mode == "ingest" && c.Step == "open") {
			return c.Step, nil
		}
	default:
		return "", access.ErrInvalid
	}
	return "", access.ErrConflict
}

// quarantine 在处理权锁内一并隔离旧会话、机器许可、分享、游标、网络通知和知识。保留原任务、历史证据与退役标记。
const quarantine = `
    UPDATE security_platform.access_policies SET revision=revision+1;
    UPDATE security_platform.principals SET state='disabled',password_hash=NULL,certificate_sha256=NULL,source_revision=source_revision+1
        WHERE state<>'retired';
    UPDATE security_platform.sessions SET expires_at=least(expires_at,clock_timestamp());
    UPDATE security_platform.connector_cursors SET expires_at=least(expires_at,clock_timestamp());
    -- 旧备份不能证明分析许可仍有效。为启用的域追加停用修订，回执、原件和保全记录保留供独立核对。
    WITH disabled AS (
        INSERT INTO security_platform.analysis_policies(enterprise_id,domain_id,revision,settings)
        SELECT d.enterprise_id,d.domain_id,d.revision+1,jsonb_build_object('enterprise_id',d.enterprise_id,
            'domain',d.domain_id,'enabled',false,'rule',jsonb_build_object('revision',d.revision+1))
        FROM security_platform.analysis_domains d
        JOIN security_platform.analysis_policies p USING(enterprise_id,domain_id,revision)
        WHERE (p.settings->>'enabled')::boolean
        RETURNING enterprise_id,domain_id,revision
    )
    UPDATE security_platform.analysis_domains d SET revision=s.revision,position=d.position+1
        FROM disabled s WHERE d.enterprise_id=s.enterprise_id AND d.domain_id=s.domain_id;
    UPDATE security_platform.report_grants SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL;
    UPDATE security_platform.operation_deliveries SET status='unknown',webhook_revoked=(webhook_sha256 IS NOT NULL)
        WHERE status='pending' OR (status='unknown' AND webhook_sha256 IS NOT NULL);
    -- 备份中的目标许可不能用于新工单。只更新启用网络目标的域，保留本地替身、目标次序、关联规则和旧版历史。
    WITH disabled AS (
        SELECT enterprise_id,domain_id,(state#>>'{policy,revision}')::bigint+1 AS revision,
            (SELECT jsonb_agg(CASE WHEN item->>'mode'='webhook'
                    THEN (item-'webhook_sha256')||'{"mode":"off"}'::jsonb ELSE item END ORDER BY n)
                FROM jsonb_array_elements(state#>'{policy,targets}') WITH ORDINALITY t(item,n)) AS targets
        FROM security_platform.operation_domains
        WHERE (state#>'{policy,targets}') @> '[{"mode":"webhook"}]'::jsonb
    ), changed AS (
        UPDATE security_platform.operation_domains d
            SET state=jsonb_set(jsonb_set(d.state,'{policy,targets}',s.targets),'{policy,revision}',to_jsonb(s.revision)),
                updated_at=clock_timestamp()
            FROM disabled s WHERE d.enterprise_id=s.enterprise_id AND d.domain_id=s.domain_id
            RETURNING d.enterprise_id,d.domain_id,s.revision,d.state->'policy' AS policy
    )
    INSERT INTO security_platform.operation_history
        (enterprise_id,domain_id,kind,object_id,revision,actor,action,reason,body)
        SELECT enterprise_id,domain_id,'policy','local',revision,'db:'||session_user,'configure',
            '恢复隔离已关闭网络通知，需重新核准接收端',policy FROM changed;
    -- 备份之后可能已有撤回。为每个已有目录追加停用版，保留已撤回条目的原依据，其余逐篇撤回。
    -- 系统隔离不冒用原审核人。执行身份由目录记录，审批单号与本次恢复一同提交。
    WITH latest AS (
        SELECT DISTINCT ON (enterprise_id,domain_id) enterprise_id,domain_id,revision,documents
        FROM security_platform.assistant_catalog ORDER BY enterprise_id,domain_id,revision DESC
    )
    INSERT INTO security_platform.assistant_catalog(enterprise_id,domain_id,revision,profile,documents)
        SELECT enterprise_id,domain_id,revision+1,'{"mode":"off"}'::jsonb,
            (SELECT coalesce(jsonb_object_agg(key,
                CASE WHEN value->>'state'='withdrawn' THEN value ELSE jsonb_build_object(
                    'id',key,'revision',(value->>'revision')::bigint+1,'state','withdrawn',
                    'reviewer','','reason','隔离恢复后须重新核准') END),'{}'::jsonb)
             FROM jsonb_each(latest.documents))
        FROM latest;
    UPDATE security_platform.service_control SET quarantined_revisions=(
        SELECT coalesce(jsonb_object_agg(enterprise_id::text,revision),'{}'::jsonb) FROM security_platform.access_policies)
        WHERE singleton;`

// Apply 独占处理权行，等待已准入的事务结束再复核清单。任何一步或审计失败都会保留先前状态。
func Apply(ctx context.Context, pool *pgxpool.Pool, c Change) (State, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var after State
	// 等待排他锁期间，先前准入的任务仍可提交。显式使用读已提交，让拿到锁后的复核读取这些结果。
	// 锁持有到本次提交，后续业务无法在核对清单与换主之间提交新变化。
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT 1 FROM security_platform.service_control WHERE singleton FOR UPDATE"); err != nil {
			return err
		}
		before, err := inspect(ctx, tx)
		if err != nil {
			return err
		}
		mode, err := transition(before, c)
		if err != nil {
			return err
		}
		if c.Step == "freeze" {
			if _, err := tx.Exec(ctx, quarantine); err != nil {
				return err
			}
		}
		// 受限期间签发的会话不能随恢复完成自动取得写入和下载权限，必须由人员重新登录。
		if c.Step == "open" {
			if _, err := tx.Exec(ctx, `UPDATE security_platform.sessions
                SET expires_at=statement_timestamp() WHERE expires_at>statement_timestamp()`); err != nil {
				return err
			}
		}
		// 查询编号和在途任务只对原处理进程有效。保留原批次清单，换主后按仍在有效期的原件重建。
		if c.Step == "freeze" || c.Step == "handover" {
			if _, err := tx.Exec(ctx, `DELETE FROM security_platform.analysis_views;
                DELETE FROM security_platform.analysis_dependencies;
                UPDATE security_platform.analysis_domains SET current_batch=NULL,published=0,lease=NULL,lease_until=NULL`); err != nil {
				return err
			}
		}
		var writer string
		err = tx.QueryRow(ctx, `UPDATE security_platform.service_control SET bound_database=current_database(),
            bound_oid=(SELECT oid FROM pg_database WHERE datname=current_database()),
            cluster_id=(SELECT system_identifier FROM pg_catalog.pg_control_system()),mode=$1,writer_id=gen_random_uuid(),
            changed_at=clock_timestamp() WHERE singleton RETURNING writer_id::text`, mode).Scan(&writer)
		if err != nil {
			return err
		}
		// 同库换主仍管理同一份历史。单独恢复的库不继承原库的清理许可，不能删去原库的分析行。
		if c.Step == "handover" {
			if _, err = tx.Exec(ctx, `UPDATE security_platform.analysis_batches SET cleanup_owner=$1,
                valid_until=least(valid_until,statement_timestamp()) WHERE coalesce(cleanup_owner,writer_id)=$2`, writer, before.WriterID); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, `INSERT INTO security_platform.recovery_history(writer_id,previous_id,mode,ticket,reviewed)
            VALUES($1,$2,$3,$4,$5)`, writer, before.WriterID, mode, c.Ticket, before); err != nil {
			return err
		}
		// 分企业记下实际处理人和审批引用，不把别家待处理的数量写进该企业的审计。
		if _, err = tx.Exec(ctx, `INSERT INTO security_platform.access_audit(enterprise_id,actor,action,target,result,reason)
            SELECT enterprise_id,'db:'||session_user,$1,$2,'success','reviewed' FROM security_platform.access_policies`,
			"recovery."+c.Step, c.Ticket); err != nil {
			return err
		}
		after, err = inspect(ctx, tx)
		return err
	})
	if err != nil {
		return State{}, err
	}
	return after, nil
}
