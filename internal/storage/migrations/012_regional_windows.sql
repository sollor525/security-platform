-- 同一处理权内按观测结束时刻查找可能跨批重叠的记录，避免每次提交都扫描全部历史。
CREATE INDEX regional_observed ON security_platform.regional_history
    (enterprise_id, domain_id, lease, observed_at) WHERE observed_at IS NOT NULL;
