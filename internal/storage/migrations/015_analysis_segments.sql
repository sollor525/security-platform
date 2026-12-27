-- 版本可以共用已核对的分析片。空值专指升级前的旧单表版本，旧页立即失效，原件、配额和清理权保留。
ALTER TABLE security_platform.analysis_batches
    ADD COLUMN segments text[] CHECK (segments IS NULL OR
        (cardinality(segments) BETWEEN 1 AND 128 AND array_position(segments,NULL) IS NULL)),
    ADD COLUMN input_summary jsonb CHECK (input_summary IS NULL OR jsonb_typeof(input_summary)='array'),
    ADD COLUMN rebuilt_count integer CHECK (rebuilt_count BETWEEN 0 AND 65536);
UPDATE security_platform.analysis_batches SET valid_until=least(valid_until,statement_timestamp());
UPDATE security_platform.analysis_domains SET current_batch=NULL,published=0,lease=NULL,lease_until=NULL;
DELETE FROM security_platform.analysis_views;

-- 收件时记录对象以外的关联端点，不复制业务内容。旧件已由迁移强制重建，重投时只需其原对象号。
ALTER TABLE security_platform.analysis_events
    ADD COLUMN related_keys text[] CHECK (related_keys IS NULL OR
        (cardinality(related_keys)<=3 AND array_position(related_keys,NULL) IS NULL));

-- 每个摘要只属于当前版的一个片。换版时只替换受影响的摘要，不为旧分页复制索引。
CREATE TABLE security_platform.analysis_dependencies (
    enterprise_id uuid NOT NULL,
    domain_id text NOT NULL,
    dependency text NOT NULL CHECK (dependency ~ '^[0-9a-f]{64}$'),
    segment_id text NOT NULL CHECK (segment_id ~ '^[0-9a-f]{32}$'),
    PRIMARY KEY (enterprise_id,domain_id,dependency),
    FOREIGN KEY (enterprise_id,domain_id) REFERENCES security_platform.analysis_domains
);
CREATE INDEX analysis_dependencies_segment ON security_platform.analysis_dependencies (enterprise_id,domain_id,segment_id);
-- 已撤回、已过期和只重投的对象也可能使旧片失效。这里不能按原文是否还在筛选。
CREATE INDEX analysis_events_change ON security_platform.analysis_events (enterprise_id,domain_id,changed_position);
CREATE INDEX analysis_events_first ON security_platform.analysis_events (enterprise_id,domain_id,first_position)
    WHERE active_parts>0 AND original IS NOT NULL AND NOT withdrawn;
