-- 每个企业的访问策略在一次事务中整体替换。企业表保留尚未设置访问策略的旧记录。
CREATE TABLE security_platform.access_policies (
    enterprise_id uuid PRIMARY KEY REFERENCES security_platform.enterprises,
    name text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    idle_minutes integer NOT NULL CHECK (idle_minutes > 0),
    max_minutes integer NOT NULL CHECK (max_minutes >= idle_minutes)
);

-- 站点和观察域的标识均在企业内唯一。提交新修订时不能悄悄移动已有观察域。
CREATE TABLE security_platform.sites (
    enterprise_id uuid NOT NULL REFERENCES security_platform.access_policies,
    site_id text NOT NULL,
    name text NOT NULL,
    department text NOT NULL,
    owner text NOT NULL,
    PRIMARY KEY (enterprise_id, site_id)
);
CREATE TABLE security_platform.domains (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    site_id text NOT NULL,
    PRIMARY KEY (enterprise_id, domain_id),
    FOREIGN KEY (enterprise_id, site_id) REFERENCES security_platform.sites
);

-- 人员、产品和采集器共用标识空间。退役保留主体号和审计依据，禁止恢复或改作另一种身份。
CREATE TABLE security_platform.principals (
    enterprise_id uuid NOT NULL REFERENCES security_platform.access_policies,
    principal_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('user', 'product', 'collector')),
    name text NOT NULL,
    state text NOT NULL CHECK (state IN ('active', 'disabled', 'retired')),
    expires_at timestamptz,
    role text NOT NULL DEFAULT '',
    permissions text[] NOT NULL DEFAULT '{}',
    password_hash bytea,
    -- 一张证书只能对应一个机器身份，跨企业也不能复用。
    certificate_sha256 text UNIQUE,
    owner text NOT NULL DEFAULT '',
    product text NOT NULL DEFAULT '',
    -- 机器许可修订独立于人员策略，未变更的来源不必重新协商。
    source_revision bigint,
    max_body_bytes integer NOT NULL DEFAULT 0,
    replay_seconds integer NOT NULL DEFAULT 0,
    max_pending integer NOT NULL DEFAULT 0,
    max_pending_bytes bigint NOT NULL DEFAULT 0,
    rate_per_second integer NOT NULL DEFAULT 0,
    PRIMARY KEY (enterprise_id, principal_id),
    CHECK ((kind = 'user' AND role <> '' AND certificate_sha256 IS NULL AND source_revision IS NULL
                AND (state <> 'active' OR password_hash IS NOT NULL))
        OR (kind <> 'user' AND role = '' AND permissions = '{}' AND password_hash IS NULL
                AND source_revision IS NOT NULL AND (state <> 'active' OR certificate_sha256 IS NOT NULL)))
);

-- 授权只绑定企业内已经登记的域，未绑定任何域时不能查询业务对象。
CREATE TABLE security_platform.principal_domains (
    enterprise_id uuid NOT NULL,
    principal_id text NOT NULL,
    domain_id text NOT NULL,
    PRIMARY KEY (enterprise_id, principal_id, domain_id),
    FOREIGN KEY (enterprise_id, principal_id) REFERENCES security_platform.principals,
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);

-- 会话只保留随机令牌的摘要。任一访问策略修订变化都会让该企业的旧会话失效。
CREATE TABLE security_platform.sessions (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    enterprise_id uuid NOT NULL,
    principal_id text NOT NULL,
    revision bigint NOT NULL,
    last_used_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (enterprise_id, principal_id) REFERENCES security_platform.principals
);
CREATE INDEX sessions_by_principal ON security_platform.sessions (enterprise_id, principal_id, expires_at);

-- 未能识别企业的拒绝记录单独保留，任何企业的审计员都不能查到。禁止存放密码、会话材料或业务原文。
CREATE TABLE security_platform.access_audit (
    request_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    enterprise_id uuid REFERENCES security_platform.enterprises,
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    result text NOT NULL,
    reason text NOT NULL
);
CREATE INDEX access_audit_recent ON security_platform.access_audit (enterprise_id, occurred_at DESC, request_id);
