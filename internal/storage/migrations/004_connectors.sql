-- 每个来源的能力声明只追加。相同能力在授权修订变化后需要重新协商。
CREATE TABLE security_platform.connector_capabilities (
    enterprise_id uuid NOT NULL REFERENCES security_platform.enterprises,
    instance_id text NOT NULL,
    revision numeric(128,0) NOT NULL CHECK (revision > 0),
    access_revision bigint NOT NULL CHECK (access_revision > 0),
    product_version text NOT NULL,
    domains text[] NOT NULL CHECK (cardinality(domains) > 0),
    max_body_bytes integer NOT NULL CHECK (max_body_bytes > 0),
    replay_seconds integer NOT NULL CHECK (replay_seconds > 0),
    negotiated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, instance_id, revision, access_revision)
);

-- 已关闭的生产周期保留在独立目录，拒绝此前未出现的旧件。
CREATE TABLE security_platform.connector_closed_epochs (
    enterprise_id uuid NOT NULL REFERENCES security_platform.enterprises,
    instance_id text NOT NULL,
    source_epoch text NOT NULL,
    closed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, instance_id, source_epoch)
);

-- 回执号、首次接收时间和重投期限随受限原件一起写入，不因重投更新。
CREATE TABLE security_platform.connector_events (
    enterprise_id uuid NOT NULL,
    instance_id text NOT NULL,
    source_epoch text NOT NULL,
    event_id text NOT NULL,
    domain_id text NOT NULL,
    receipt_id text NOT NULL UNIQUE DEFAULT ('rc-' || gen_random_uuid()::text),
    received_at timestamptz NOT NULL,
    replay_until timestamptz NOT NULL CHECK (replay_until > received_at),
    original bytea NOT NULL CHECK (octet_length(original) BETWEEN 1 AND 1048576),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    source_ref text NOT NULL,
    native_id text NOT NULL,
    parent_id text NOT NULL,
    native_revision text NOT NULL,
    -- 保留纳秒精度和未知时间，不能拿服务端接收时刻填补。
    observed_at text,
    PRIMARY KEY (enterprise_id, instance_id, source_epoch, event_id),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);
CREATE INDEX connector_event_rate ON security_platform.connector_events (enterprise_id, instance_id, received_at);
CREATE INDEX connector_event_listener ON security_platform.connector_events (enterprise_id, domain_id, instance_id, native_id);

-- 核验任务独立于原文。每次重新领取更新尝试号和截止，旧处理者不能提交。
CREATE TABLE security_platform.connector_jobs (
    receipt_id text PRIMARY KEY REFERENCES security_platform.connector_events (receipt_id),
    processing text NOT NULL DEFAULT 'pending' CHECK (processing IN ('pending', 'held', 'rejected', 'published')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reason text,
    object_ref text,
    view_version bigint,
    -- 迟到资料进入历史但不改变已经发布的较新观察。
    advances_view boolean NOT NULL DEFAULT false CHECK (NOT advances_view OR processing = 'published'),
    finished_at timestamptz,
    CHECK ((processing = 'published') = (object_ref IS NOT NULL)),
    CHECK ((processing IN ('held','rejected')) = (reason IS NOT NULL)),
    CHECK ((processing = 'pending') = (view_version IS NULL)),
    CHECK ((processing = 'pending') = (finished_at IS NULL))
);
CREATE INDEX connector_job_pending ON security_platform.connector_jobs (available_at, receipt_id) WHERE processing = 'pending';

-- 同一观察域的发布按事务串行递增。游标只能看见冻结版本及之前已提交的结果。
CREATE TABLE security_platform.connector_versions (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    version bigint NOT NULL CHECK (version > 0),
    PRIMARY KEY (enterprise_id, domain_id),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);
CREATE TABLE security_platform.connector_cursors (
    cursor_id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
    enterprise_id uuid NOT NULL,
    principal_id text NOT NULL,
    access_revision bigint NOT NULL,
    domain_id text NOT NULL,
    page_size integer NOT NULL CHECK (page_size BETWEEN 1 AND 100),
    as_of timestamptz NOT NULL,
    version bigint NOT NULL,
    last_ref text NOT NULL,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);
CREATE INDEX connector_cursor_expiry ON security_platform.connector_cursors (expires_at);

-- 仅保存最后一次成功提交的位置，换库、换域或换快照不能沿用上一页的游标。
CREATE TABLE security_platform.connector_checkpoints (
    enterprise_id uuid NOT NULL,
    instance_id text NOT NULL,
    domain_id text NOT NULL,
    source_epoch text NOT NULL,
    database_id text NOT NULL,
    snapshot text NOT NULL,
    page_cursor text NOT NULL,
    next_cursor text NOT NULL,
    page_digest bytea NOT NULL CHECK (octet_length(page_digest) = 32),
    committed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, instance_id, domain_id),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);

-- 封存已结束或无法续读的快照。正常读完不记缺口，异常中断则保留最后可证实的位置及缺口时间。
CREATE TABLE security_platform.connector_archives (
    enterprise_id uuid NOT NULL,
    instance_id text NOT NULL,
    domain_id text NOT NULL,
    source_epoch text NOT NULL,
    database_id text NOT NULL,
    snapshot text NOT NULL,
    next_cursor text NOT NULL,
    committed_at timestamptz NOT NULL,
    archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    gap_version bigint,
    reason text CHECK (reason IN ('source_reset','snapshot_expired')),
    CHECK ((gap_version IS NULL) = (reason IS NULL)),
    PRIMARY KEY (enterprise_id, instance_id, domain_id, source_epoch, database_id, snapshot),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);
