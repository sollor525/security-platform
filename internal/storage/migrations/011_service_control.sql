-- 处理权只属于这一份数据库。隔离恢复、切换和每一步重新开放都更换编号，旧进程不得继续提交。
CREATE TABLE security_platform.service_control (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    bound_database text NOT NULL DEFAULT current_database(),
    bound_oid oid NOT NULL,
    -- 不同集群的数据库名和内部编号可能相同。物理克隆仍需在部署侧隔离。
    cluster_id bigint NOT NULL,
    writer_id uuid NOT NULL DEFAULT gen_random_uuid(),
    mode text NOT NULL DEFAULT 'open' CHECK (mode IN ('open','locked','read','ingest')),
    quarantined_revisions jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(quarantined_revisions)='object'),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
-- 旧库没有原始集群和库编号，原地升级与还原旧快照无法区分。已有授权时以无效库编号 0 保持未绑定，
-- 只有显式隔离、清除旧凭证并替换全部企业的授权后才能分步开放。空库沿用首次配置流程。
WITH policies AS (
    SELECT jsonb_object_agg(enterprise_id::text,revision) AS revisions FROM security_platform.access_policies
)
INSERT INTO security_platform.service_control (bound_oid,cluster_id,mode,quarantined_revisions)
    SELECT CASE WHEN revisions IS NULL THEN oid ELSE 0::oid END,
           (SELECT system_identifier FROM pg_catalog.pg_control_system()),
           CASE WHEN revisions IS NULL THEN 'open' ELSE 'locked' END,
           coalesce(revisions,'{}'::jsonb)
    FROM pg_database CROSS JOIN policies WHERE datname=current_database();

-- 操作审批号与实际核对的范围、未决任务和位置摘要一并保留，不保存密钥、会话或业务原文。
CREATE TABLE security_platform.recovery_history (
    writer_id uuid PRIMARY KEY,
    previous_id uuid NOT NULL,
    mode text NOT NULL,
    operator_name text NOT NULL DEFAULT session_user,
    ticket text NOT NULL,
    reviewed jsonb NOT NULL CHECK (jsonb_typeof(reviewed)='object'),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
