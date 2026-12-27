-- 每个观察域保留一份有上限的运营资料。业务修改和通知替身按域加锁，互不跨域。
CREATE TABLE security_platform.operation_domains (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    state jsonb NOT NULL DEFAULT '{}',
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (enterprise_id, domain_id),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains,
    CHECK (jsonb_typeof(state) = 'object' AND octet_length(state::text) <= 16777216)
);

-- 业务修订逐次追加。保留当时完整结论和来源引用，后续拆分或复核不覆盖此前判断。
CREATE TABLE security_platform.operation_history (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('policy','finding','incident','risk','case')),
    object_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    actor text NOT NULL,
    action text NOT NULL,
    reason text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    body jsonb NOT NULL CHECK (jsonb_typeof(body)='object'),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.operation_domains
);
CREATE INDEX operation_changes ON security_platform.operation_history (enterprise_id, domain_id, sequence DESC);

-- 请求标识只在同一企业、域和已验证人员下有效。重复时必须核对原命令，不重复派单。
CREATE TABLE security_platform.operation_commands (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    actor text NOT NULL,
    request_id text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (enterprise_id, domain_id, actor, request_id),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.operation_domains
);

-- 仅有本地替身可领取。没有外部目标、地址、账号材料或通用执行参数。
CREATE TABLE security_platform.operation_deliveries (
    delivery_id text PRIMARY KEY DEFAULT ('notice-' || gen_random_uuid()::text),
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    case_id text NOT NULL,
    revision bigint NOT NULL,
    target_id text NOT NULL,
    recipient text NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','cancelled','failed','unknown','confirmed')),
    available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    callback_id text,
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.operation_domains,
    UNIQUE (enterprise_id, domain_id, case_id, revision, target_id),
    UNIQUE (enterprise_id, domain_id, target_id, callback_id)
);
CREATE INDEX operation_ready ON security_platform.operation_deliveries (available_at, delivery_id) WHERE status='pending';
CREATE INDEX operation_domain_receipts ON security_platform.operation_deliveries (enterprise_id, domain_id, available_at DESC);

-- 发送结果独立于工单状态，重试不能覆盖之前的失败。
CREATE TABLE security_platform.operation_attempts (
    delivery_id text NOT NULL REFERENCES security_platform.operation_deliveries,
    attempt integer NOT NULL CHECK (attempt > 0),
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    result text NOT NULL,
    PRIMARY KEY (delivery_id, attempt)
);
