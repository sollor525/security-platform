-- 一个观察域由一名采集器负责，最大修订号是当前处理权。保留旧计划核对迟到批次的许可，不沿用旧进度。
CREATE TABLE security_platform.regional_plans (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    lease bigint NOT NULL CHECK (lease > 0),
    collector_id text NOT NULL,
    source_revision bigint NOT NULL CHECK (source_revision > 0),
    plan jsonb NOT NULL CHECK (jsonb_typeof(plan) = 'object'),
    last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    changed_by text NOT NULL DEFAULT session_user,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, domain_id, lease),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains,
    FOREIGN KEY (enterprise_id, collector_id) REFERENCES security_platform.principals
);

-- 一个处理权只绑定一个来源和生产周期。确认号连续，重传按原来的批次摘要和回执核对。
CREATE TABLE security_platform.regional_receipts (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    lease bigint NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, domain_id, lease, sequence),
    FOREIGN KEY (enterprise_id, domain_id, lease) REFERENCES security_platform.regional_plans
);

-- 每个采集项独立保留最近一次成功、计数基准和告警进度。当前值与历史、回执在同一事务内更新。
CREATE TABLE security_platform.regional_items (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    item_id text NOT NULL,
    lease bigint NOT NULL,
    body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
    PRIMARY KEY (enterprise_id, domain_id, item_id),
    FOREIGN KEY (enterprise_id, domain_id, lease) REFERENCES security_platform.regional_plans
);

-- 观测号来自设备或稳定的生产记录，主备切换也不得重复发布。仅保存校验过的摘要，不存原始报文。
CREATE TABLE security_platform.regional_history (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    item_id text NOT NULL,
    observation_id text NOT NULL,
    lease bigint NOT NULL,
    sequence bigint NOT NULL,
    observed_at timestamptz,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    digest bytea NOT NULL CHECK (octet_length(digest) = 32),
    reading jsonb NOT NULL CHECK (jsonb_typeof(reading) = 'object'),
    historical boolean NOT NULL,
    -- 原摘要只用于重投核对。报告以平台实际判定的采样状态和缺口为准，空记录并非故障。
    sample_status text NOT NULL CHECK (sample_status <> ''),
    gap text NOT NULL,
    CHECK ((sample_status='historical')=historical),
    CHECK (sample_status NOT IN ('empty','historical') OR gap=''),
    event_kind text NOT NULL,
    suppressed boolean NOT NULL,
    PRIMARY KEY (enterprise_id, domain_id, item_id, observation_id),
    FOREIGN KEY (enterprise_id, domain_id, lease, sequence)
        REFERENCES security_platform.regional_receipts DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX regional_events ON security_platform.regional_history
    (enterprise_id, domain_id, received_at DESC) WHERE event_kind <> '';
