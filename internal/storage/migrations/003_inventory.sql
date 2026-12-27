-- 资产编号只在本企业内有意义。身份与生命周期一经确认就固定，地址和名称仅随修订保存。
CREATE TABLE security_platform.inventory_objects (
    enterprise_id uuid NOT NULL,
    object_id text NOT NULL,
    domain_id text NOT NULL,
    instance_id text NOT NULL,
    object_type text NOT NULL,
    native_id text NOT NULL,
    epoch text NOT NULL,
    -- 产品核验结果和人工台账走独立入口，不允许相互改写身份。
    origin text NOT NULL CHECK (origin IN ('ledger', 'product')),
    PRIMARY KEY (enterprise_id, object_id),
    UNIQUE (enterprise_id, domain_id, instance_id, object_type, native_id, epoch),
    FOREIGN KEY (enterprise_id, domain_id) REFERENCES security_platform.domains
);

-- 同一批次的变化在调用方的事务中一起发布。旧修订只读，迟到资料按观察和发布时间分别回放。
CREATE TABLE security_platform.inventory_history (
    enterprise_id uuid NOT NULL,
    category text NOT NULL CHECK (category IN ('asset', 'relation', 'identity', 'gap')),
    record_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    -- 查询时按两端的当前授权裁剪。单点资料只关联左端。
    left_id text NOT NULL,
    right_id text,
    observed_at timestamptz,
    published_at timestamptz NOT NULL,
    -- 人工修正保留数据库操作者。产品上报的来源标识在各条正文中。
    recorded_by text NOT NULL DEFAULT current_user,
    body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
    PRIMARY KEY (enterprise_id, category, record_id, revision),
    FOREIGN KEY (enterprise_id, left_id) REFERENCES security_platform.inventory_objects,
    FOREIGN KEY (enterprise_id, right_id) REFERENCES security_platform.inventory_objects
);
CREATE INDEX inventory_replay ON security_platform.inventory_history
    (enterprise_id, category, record_id, observed_at DESC NULLS LAST, revision DESC);
CREATE INDEX inventory_publications ON security_platform.inventory_history (enterprise_id, published_at);

-- 布局不参与图版本计算。空所有者代表域内共享，空域仅允许个人保存跨域布局。
CREATE TABLE security_platform.inventory_layouts (
    enterprise_id uuid NOT NULL REFERENCES security_platform.enterprises,
    domain_id text NOT NULL,
    owner_id text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    -- 记录此版本的保存者和保存时间，回退只创建新的布局版本。
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL,
    positions jsonb NOT NULL CHECK (jsonb_typeof(positions) = 'object'),
    PRIMARY KEY (enterprise_id, domain_id, owner_id, revision),
    CHECK (owner_id <> '' OR domain_id <> '')
);
