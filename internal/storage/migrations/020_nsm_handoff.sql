-- 人工批准页和 NSM 持续出口按同一规则生成命中号。只为尚有原文的记录保留交接索引，随原件一同清理。
ALTER TABLE security_platform.analysis_events
    ADD COLUMN nsm_hit text CHECK (nsm_hit IS NULL OR nsm_hit ~ '^nsm-hit-[0-9a-f]{64}$');

-- 仅提取已通过接入检查的 NSM 命中。历史记录的来源、原始协议字节和已有回执保持不变。
WITH old AS (
    SELECT receipt_id, convert_from(original,'UTF8')::json AS body
    FROM security_platform.analysis_events
    WHERE original IS NOT NULL AND category='alert.observed'
)
UPDATE security_platform.analysis_events AS e
SET nsm_hit=old.body->'alert'->>'native_id'
FROM old
WHERE e.receipt_id=old.receipt_id AND old.body->>'product'='nsm'
    AND old.body->'alert'->>'native_id' ~ '^nsm-hit-[0-9a-f]{64}$';

CREATE INDEX analysis_nsm_handoff ON security_platform.analysis_events (enterprise_id,domain_id,nsm_hit)
    WHERE nsm_hit IS NOT NULL;
