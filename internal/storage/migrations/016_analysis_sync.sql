-- 同一企业、域、规则修订、实例和观察点只保留最近一轮已核实的同步状态。
-- 没有上报时两列均为空，不用零计数代替。来源不能自行指定平台收到时间。
ALTER TABLE security_platform.analysis_agreements
    ADD COLUMN sync_progress jsonb,
    ADD COLUMN sync_received_at timestamptz,
    ADD CONSTRAINT analysis_sync_progress CHECK (
        (sync_progress IS NULL)=(sync_received_at IS NULL) AND
        (sync_progress IS NULL OR (jsonb_typeof(sync_progress)='object' AND octet_length(sync_progress::text)<=4096))
    );
