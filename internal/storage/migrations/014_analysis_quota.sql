-- 在线量按整个观察域限制，未首次发布的原件另按来源跨域共享积压额度。
-- 保留已核实的位置，避免换版、停用或清理清单使旧件再次占用来源额度。
CREATE TABLE security_platform.analysis_quota (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    instance_id text NOT NULL,
    published bigint NOT NULL DEFAULT 0 CHECK (published>=0),
    online_count bigint NOT NULL CHECK (online_count>=0),
    online_bytes bigint NOT NULL CHECK (online_bytes>=0),
    pending_count bigint NOT NULL CHECK (pending_count BETWEEN 0 AND online_count),
    pending_bytes bigint NOT NULL CHECK (pending_bytes BETWEEN 0 AND online_bytes),
    -- 最早可能释放空间的时间，到达后如额度不足则按实际在线期限重算。
    recheck_at timestamptz NOT NULL,
    PRIMARY KEY (enterprise_id,domain_id,instance_id),
    FOREIGN KEY (enterprise_id,domain_id) REFERENCES security_platform.analysis_domains,
    FOREIGN KEY (enterprise_id,instance_id) REFERENCES security_platform.principals
);
CREATE INDEX analysis_quota_source ON security_platform.analysis_quota (enterprise_id,instance_id)
    WHERE pending_count>0;
CREATE INDEX analysis_events_pending ON security_platform.analysis_events
    (enterprise_id,domain_id,instance_id,first_position) WHERE original IS NOT NULL;
CREATE INDEX analysis_events_online ON security_platform.analysis_events
    (enterprise_id,domain_id,online_until) WHERE original IS NOT NULL;

-- 升级已有分析库时，按当前发布位置初始化，受保全但已到期的原件不参加在线统计。
INSERT INTO security_platform.analysis_quota
    (enterprise_id,domain_id,instance_id,published,online_count,online_bytes,pending_count,pending_bytes,recheck_at)
SELECT e.enterprise_id,e.domain_id,e.instance_id,d.published,count(*),sum(octet_length(e.original)),
       count(*) FILTER (WHERE e.first_position>d.published),
       coalesce(sum(octet_length(e.original)) FILTER (WHERE e.first_position>d.published),0),
       min(e.online_until)
FROM security_platform.analysis_events e JOIN security_platform.analysis_domains d USING(enterprise_id,domain_id)
WHERE e.original IS NOT NULL AND e.online_until>statement_timestamp()
GROUP BY e.enterprise_id,e.domain_id,e.instance_id,d.published;
