-- 每次人工发布追加一个完整、限量的目录快照。检索只读最新版本，不建立独立的片段或答案缓存。
CREATE TABLE security_platform.assistant_catalog (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    recorded_by text NOT NULL DEFAULT current_user,
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    profile jsonb NOT NULL CHECK (jsonb_typeof(profile) = 'object'),
    documents jsonb NOT NULL CHECK (jsonb_typeof(documents) = 'object' AND octet_length(documents::text) <= 524288),
    PRIMARY KEY (enterprise_id, domain_id, revision),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);

-- 只保留用途、版本、用量和引用标识。原问题、回答全文和知识片段不写入调用审计。
CREATE TABLE security_platform.assistant_calls (
    request_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    principal_id text NOT NULL,
    policy_revision bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    catalog_revision bigint NOT NULL,
    model text NOT NULL,
    template text NOT NULL,
    intent text NOT NULL,
    status text NOT NULL CHECK (status IN ('ok','disabled','busy','timeout','quota','clarify','insufficient')),
    input_chars integer NOT NULL CHECK (input_chars >= 0),
    output_chars integer NOT NULL CHECK (output_chars >= 0),
    charged boolean NOT NULL,
    citations jsonb NOT NULL CHECK (jsonb_typeof(citations) = 'array'),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);
CREATE INDEX assistant_daily_usage ON security_platform.assistant_calls
    (enterprise_id, domain_id, principal_id, created_at DESC);

-- 个人核对记录只能绑定本人本域的已核实回答。修订、驳回均追加版本，不直接创建工单或报告。
CREATE TABLE security_platform.assistant_drafts (
    request_id uuid NOT NULL REFERENCES security_platform.assistant_calls,
    revision bigint NOT NULL CHECK (revision > 0),
    kind text NOT NULL CHECK (kind IN ('case','report')),
    action text NOT NULL CHECK (action IN ('save','revise','reject')),
    note text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (request_id, revision)
);
