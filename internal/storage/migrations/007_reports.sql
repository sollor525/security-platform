-- 每次生成占用一个独立编号。固定的正文和摘要与草稿同时入库，审核只更新状态，不覆盖任何版本。
CREATE TABLE security_platform.report_revisions (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    report_id text NOT NULL,
    series_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    author text NOT NULL,
    access_revision bigint NOT NULL CHECK (access_revision > 0),
    request_id text NOT NULL,
    request_body jsonb NOT NULL CHECK (jsonb_typeof(request_body)='object'),
    template text NOT NULL,
    required text[] NOT NULL,
    created_at timestamptz NOT NULL,
    document bytea NOT NULL CHECK (octet_length(document) BETWEEN 1 AND 1048576),
    digest bytea NOT NULL CHECK (octet_length(digest)=32),
    status text NOT NULL CHECK (status IN ('draft','submitted','published','returned')),
    submitted_at timestamptz,
    reviewed_at timestamptz,
    reviewer text,
    decision text,
    PRIMARY KEY (enterprise_id,report_id),
    UNIQUE (enterprise_id,series_id,revision),
    UNIQUE (enterprise_id,author,request_id),
    FOREIGN KEY (enterprise_id,domain_id) REFERENCES security_platform.domains,
    FOREIGN KEY (enterprise_id,author) REFERENCES security_platform.principals,
    FOREIGN KEY (enterprise_id,reviewer) REFERENCES security_platform.principals,
    CHECK (reviewer IS NULL OR reviewer<>author),
    CHECK ((status='draft') = (submitted_at IS NULL)),
    CHECK ((status IN ('returned','published')) =
        (reviewed_at IS NOT NULL AND reviewer IS NOT NULL AND decision IS NOT NULL))
);
CREATE INDEX report_scope ON security_platform.report_revisions (enterprise_id,domain_id,created_at DESC);

-- 分享仅对一个定稿、一个收件人和一个授权修订有效。撤回保留原来生效的区间。
CREATE TABLE security_platform.report_grants (
    enterprise_id uuid NOT NULL,
    report_id text NOT NULL,
    recipient text NOT NULL,
    access_revision bigint NOT NULL CHECK (access_revision > 0),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (enterprise_id,report_id,recipient,issued_at),
    FOREIGN KEY (enterprise_id,report_id) REFERENCES security_platform.report_revisions,
    FOREIGN KEY (enterprise_id,recipient) REFERENCES security_platform.principals,
    CHECK (expires_at>issued_at)
);
