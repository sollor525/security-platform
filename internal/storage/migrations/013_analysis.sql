-- 按企业和观察域保存已批准的来源、字段类别和规则。旧修订只用于复核，不能重新授予当前权限。
CREATE TABLE security_platform.analysis_policies (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision>0),
    settings jsonb NOT NULL CHECK (jsonb_typeof(settings)='object'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id,domain_id,revision),
    FOREIGN KEY (enterprise_id,domain_id) REFERENCES security_platform.domains
);

-- 每域一行协调提交顺序。每次接收、重投或设置变化只推进一个序号，不在此行存放请求正文。
CREATE TABLE security_platform.analysis_domains (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    revision bigint NOT NULL,
    position bigint NOT NULL DEFAULT 1 CHECK (position>0),
    published bigint NOT NULL DEFAULT 0 CHECK (published BETWEEN 0 AND position),
    current_batch text,
    lease text,
    lease_until timestamptz,
    CHECK ((lease IS NULL)=(lease_until IS NULL)),
    PRIMARY KEY (enterprise_id,domain_id),
    FOREIGN KEY (enterprise_id,domain_id,revision) REFERENCES security_platform.analysis_policies
);

-- 双向证书对应的来源按观察点逐项协商。更换许可或规则修订后须重新声明。
CREATE TABLE security_platform.analysis_agreements (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    revision bigint NOT NULL,
    instance_id text NOT NULL,
    sensor text NOT NULL,
    source_revision bigint NOT NULL,
    negotiated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id,domain_id,revision,instance_id,sensor),
    FOREIGN KEY (enterprise_id,domain_id,revision) REFERENCES security_platform.analysis_policies,
    FOREIGN KEY (enterprise_id,instance_id) REFERENCES security_platform.principals
);

-- 受限原文与待分析位置同事务提交。首次接收和原位置不变，重投只更新额外次数及最后变化位置。
CREATE TABLE security_platform.analysis_events (
    enterprise_id uuid NOT NULL,
    instance_id text NOT NULL,
    source_epoch text NOT NULL,
    event_id text NOT NULL,
    domain_id text NOT NULL,
    revision bigint NOT NULL,
    sensor text NOT NULL,
    category text NOT NULL CHECK (category IN ('transaction.observed','alert.observed','mapping.observed')),
    receipt_id text NOT NULL UNIQUE DEFAULT ('ar-' || gen_random_uuid()::text),
    received_at timestamptz NOT NULL,
    replay_until timestamptz NOT NULL CHECK (replay_until>received_at),
    expires_at timestamptz NOT NULL CHECK (expires_at>=replay_until),
    -- 长保留按整分钟提前结束分析使用，原件和重投期限仍精确到首次收件时刻。
    online_until timestamptz GENERATED ALWAYS AS (CASE WHEN expires_at-received_at>=interval '2 minutes'
        THEN date_bin(interval '1 minute',expires_at,timestamptz '2000-01-01 00:00:00+00') ELSE expires_at END) STORED,
    -- 仅保留来源内对象身份摘要和修订依据，撤回或更正的原文到期后也不能恢复其旧值。
    object_key text NOT NULL CHECK (object_key ~ '^[0-9a-f]{64}$'),
    object_revision bigint NOT NULL CHECK (object_revision>0),
    active_parts integer NOT NULL CHECK (active_parts BETWEEN 0 AND 3),
    withdrawn boolean NOT NULL,
    mapping_kind text NOT NULL,
    mapping_digest bytea,
    CHECK ((category='mapping.observed' AND mapping_kind IN ('request','connection','listener') AND
        mapping_digest IS NOT NULL AND octet_length(mapping_digest)=32)
        OR (category<>'mapping.observed' AND mapping_kind='' AND mapping_digest IS NULL)),
    original bytea CHECK (octet_length(original) BETWEEN 1 AND 1048576),
    digest bytea NOT NULL CHECK (octet_length(digest)=32),
    -- 授权范围变化后不得拿旧的尝试编号与新范围里的请求配对。
    reference_scope text NOT NULL,
    -- 保全仅阻止原件清理，不延长重投、分析或人员访问期限。解除时必须核对同一工单号。
    hold_ticket text CHECK (hold_ticket IS NULL OR original IS NOT NULL),
    retries integer NOT NULL DEFAULT 0 CHECK (retries>=0),
    first_position bigint NOT NULL CHECK (first_position>0),
    changed_position bigint NOT NULL CHECK (changed_position>=first_position),
    -- 所有有效侧均被覆盖的收件位置。旧版仍可见期间，回执不能提前报告替换已经发布。
    superseded_position bigint CHECK (superseded_position>=first_position),
    CHECK ((active_parts=0)=(superseded_position IS NOT NULL)),
    PRIMARY KEY (enterprise_id,instance_id,source_epoch,event_id),
    FOREIGN KEY (enterprise_id,domain_id,revision,instance_id,sensor) REFERENCES security_platform.analysis_agreements
);
CREATE INDEX analysis_events_domain ON security_platform.analysis_events (enterprise_id,domain_id,expires_at)
    WHERE original IS NOT NULL;
CREATE INDEX analysis_events_revisions ON security_platform.analysis_events (enterprise_id,domain_id,object_key,object_revision);
CREATE INDEX analysis_events_active ON security_platform.analysis_events (enterprise_id,domain_id,object_key)
    WHERE active_parts>0;
CREATE INDEX analysis_events_rate ON security_platform.analysis_events (enterprise_id,instance_id,received_at);

-- 一次领取只写一个独立批次。程序失效后残留的分析行没有已发布清单，查询方不能看见。
CREATE TABLE security_platform.analysis_batches (
    batch_id text PRIMARY KEY CHECK (batch_id ~ '^[0-9a-f]{32}$'),
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    revision bigint NOT NULL,
    position bigint NOT NULL,
    writer_id uuid NOT NULL,
    -- 只有同库正常换主才移交旧批次清理权，恢复到其他库时不得清理原库仍在使用的行。
    cleanup_owner uuid,
    scope_hash bytea NOT NULL CHECK (octet_length(scope_hash)=32),
    as_of timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    incomplete boolean NOT NULL DEFAULT true,
    mapping_limited boolean NOT NULL DEFAULT false,
    phase text NOT NULL CHECK (phase IN ('building','published','purging')),
    published_at timestamptz,
    seal jsonb,
    CHECK (phase<>'published' OR (published_at IS NOT NULL AND seal IS NOT NULL)),
    FOREIGN KEY (enterprise_id,domain_id,revision) REFERENCES security_platform.analysis_policies
);
CREATE INDEX analysis_batches_expiry ON security_platform.analysis_batches (enterprise_id,domain_id,valid_until);

-- 每个分析版本仅给同一人、同一授权修订及同一观察域复用。对外不暴露分析库写入号。
CREATE TABLE security_platform.analysis_views (
    view_id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    batch_id text NOT NULL REFERENCES security_platform.analysis_batches,
    enterprise_id uuid NOT NULL,
    principal_id text NOT NULL,
    access_revision bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (enterprise_id,principal_id) REFERENCES security_platform.principals,
    UNIQUE (batch_id,enterprise_id,principal_id,access_revision)
);
