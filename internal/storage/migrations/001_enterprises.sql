-- 企业是身份和来源的归属范围。只建表，不创建默认企业或账号。
CREATE TABLE security_platform.enterprises (
    -- 平台分配的企业唯一标识，独立于显示名称和外部产品编号。
    enterprise_id uuid PRIMARY KEY,
    -- 由数据库记录创建时间，保存绝对时刻。
    created_at timestamptz NOT NULL DEFAULT now()
);
