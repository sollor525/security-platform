-- 按企业逐次保留策略。未列出期限的资料不允许自动处置。
CREATE TABLE security_platform.retention_policies (
    enterprise_id uuid NOT NULL REFERENCES security_platform.enterprises,
    revision bigint NOT NULL CHECK (revision > 0),
    days jsonb NOT NULL CHECK (jsonb_typeof(days)='object'),
    changed_by text NOT NULL DEFAULT session_user,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, revision)
);

-- 保全和解除都保留当时的操作者、时刻及依据编号，不保存调查正文。
CREATE TABLE security_platform.retention_holds (
    hold_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    enterprise_id uuid NOT NULL REFERENCES security_platform.enterprises,
    category text NOT NULL,
    ref text NOT NULL,
    reason text NOT NULL,
    held_by text NOT NULL DEFAULT session_user,
    held_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    until_at timestamptz,
    lifted_at timestamptz,
    lifted_by text,
    lifted_reason text,
    CHECK (until_at IS NULL OR until_at > held_at),
    CHECK ((lifted_at IS NULL) = (lifted_by IS NULL) AND (lifted_at IS NULL) = (lifted_reason IS NULL))
);
CREATE UNIQUE INDEX active_retention_hold ON security_platform.retention_holds (enterprise_id,category,ref)
    WHERE lifted_at IS NULL;

-- 密文和清单同库保存，用于验证归档流程，不计作独立备份。密钥由受信命令从标准输入另行取得。
CREATE TABLE security_platform.retention_archives (
    enterprise_id uuid NOT NULL,
    archive_id uuid NOT NULL DEFAULT gen_random_uuid(),
    category text NOT NULL CHECK (category IN ('original','summary')),
    ref text NOT NULL,
    domain_id text NOT NULL,
    policy_revision bigint NOT NULL,
    raw_size integer NOT NULL CHECK (raw_size BETWEEN 1 AND 1048576),
    digest bytea NOT NULL CHECK (octet_length(digest)=32),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext)=raw_size+28),
    sealed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    sealed_by text NOT NULL DEFAULT session_user,
    verified_at timestamptz,
    verified_by text,
    released_at timestamptz,
    PRIMARY KEY (enterprise_id, archive_id),
    UNIQUE (enterprise_id, category, ref),
    FOREIGN KEY (enterprise_id, policy_revision) REFERENCES security_platform.retention_policies,
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains,
    CHECK ((verified_at IS NULL)=(verified_by IS NULL)),
    CHECK (released_at IS NULL OR verified_at IS NOT NULL)
);

-- 只允许将已保存的热副本切换为同企业的归档引用。身份、回执、摘要和去重依据始终留在原表。
ALTER TABLE security_platform.connector_events
    ADD COLUMN retention_archive uuid,
    ALTER COLUMN original DROP NOT NULL,
    ADD FOREIGN KEY (enterprise_id, retention_archive) REFERENCES security_platform.retention_archives,
    ADD CHECK ((original IS NULL) = (retention_archive IS NOT NULL));

ALTER TABLE security_platform.regional_history
    ADD COLUMN retention_archive uuid,
    ALTER COLUMN reading DROP NOT NULL,
    ADD FOREIGN KEY (enterprise_id, retention_archive) REFERENCES security_platform.retention_archives,
    ADD CHECK ((reading IS NULL) = (retention_archive IS NOT NULL));

-- 只向本地管理入口提供引用和占用情况。未知依赖默认保留，清单不包含原始内容或身份凭据。
CREATE VIEW security_platform.retention_catalogue AS
    SELECT e.enterprise_id, 'original'::text AS category, e.receipt_id AS ref, e.domain_id,
        e.received_at AS recorded_at, e.replay_until, octet_length(e.original) AS hot_bytes,
        CASE j.processing WHEN 'rejected' THEN '' WHEN 'pending' THEN 'pending_job'
            WHEN 'held' THEN 'pending_review' WHEN 'published' THEN 'inventory_reference'
            ELSE 'unknown_dependency' END AS dependency
    FROM security_platform.connector_events e LEFT JOIN security_platform.connector_jobs j USING (receipt_id)
    UNION ALL
    SELECT enterprise_id, CASE WHEN event_kind='' THEN 'summary' ELSE 'alarm' END,
        'regional/'||domain_id||'/'||item_id||'/'||observation_id, domain_id, received_at, NULL,
        octet_length(reading::text), CASE WHEN event_kind<>'' THEN 'event_evidence'
            WHEN NOT historical THEN 'published_summary' ELSE '' END
    FROM security_platform.regional_history
    UNION ALL
    SELECT h.enterprise_id, CASE WHEN h.category='relation' THEN 'topology' ELSE 'asset' END,
        h.category||'/'||h.record_id||'/'||h.revision::text, o.domain_id, h.published_at, NULL,
        octet_length(h.body::text), 'historical_replay'
    FROM security_platform.inventory_history h JOIN security_platform.inventory_objects o
        ON o.enterprise_id=h.enterprise_id AND o.object_id=h.left_id
    UNION ALL
    SELECT h.enterprise_id, CASE WHEN h.kind='finding' THEN 'alarm' ELSE h.kind END,
        'operation/'||h.sequence::text, h.domain_id, h.recorded_at, NULL, octet_length(h.body::text),
        CASE WHEN h.kind='case' AND EXISTS(
            SELECT 1 FROM security_platform.operation_deliveries d WHERE d.enterprise_id=h.enterprise_id
                AND d.domain_id=h.domain_id AND d.case_id=h.object_id AND d.status IN ('pending','unknown'))
            THEN 'pending_delivery' ELSE 'workflow_history' END
    FROM security_platform.operation_history h WHERE h.kind IN ('finding','incident','case')
    UNION ALL
    SELECT r.enterprise_id, 'report', r.report_id, r.domain_id, r.created_at, NULL,
        octet_length(r.document), CASE WHEN EXISTS(
            SELECT 1 FROM security_platform.report_grants g WHERE g.enterprise_id=r.enterprise_id
                AND g.report_id=r.report_id AND g.revoked_at IS NULL AND g.expires_at>statement_timestamp())
            THEN 'active_grant' WHEN r.status IN ('draft','submitted') THEN 'pending_review' ELSE 'report_revision' END
    FROM security_platform.report_revisions r
    UNION ALL
    SELECT enterprise_id, 'audit', request_id::text, '', occurred_at, NULL, pg_column_size(a), 'audit_evidence'
    FROM security_platform.access_audit a WHERE enterprise_id IS NOT NULL;
