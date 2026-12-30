-- 原有待办始终没有网络许可。只有明确批准的工单修订才会写入目标摘要和收件人权限修订。
ALTER TABLE security_platform.operation_deliveries
    ADD COLUMN queued_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ADD COLUMN webhook_sha256 text,
    ADD COLUMN webhook_access_revision bigint,
    ADD COLUMN webhook_revoked boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT bound_webhook CHECK (
        (webhook_sha256 IS NULL AND webhook_access_revision IS NULL AND NOT webhook_revoked) OR
        (webhook_sha256 IS NOT NULL AND webhook_sha256 ~ '^[0-9a-f]{64}$'
            AND webhook_access_revision IS NOT NULL AND webhook_access_revision > 0)
    );

-- 每个投递进程只按自己获准的目标领取，不等待其他目标的队列。
CREATE INDEX operation_webhook_ready ON security_platform.operation_deliveries
    (webhook_sha256,available_at,delivery_id)
    WHERE webhook_sha256 IS NOT NULL AND status='pending';
