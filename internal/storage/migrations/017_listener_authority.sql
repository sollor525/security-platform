-- 用首次收件实际采用的许可和声明复核监听来源。旧件没有这份记录，不能拿今天的许可追认。
ALTER TABLE security_platform.connector_events
    ADD COLUMN access_revision bigint,
    ADD COLUMN capability_revision numeric(128,0),
    ADD CHECK ((access_revision IS NULL) = (capability_revision IS NULL)),
    ADD FOREIGN KEY (enterprise_id, instance_id, capability_revision, access_revision)
        REFERENCES security_platform.connector_capabilities (enterprise_id, instance_id, revision, access_revision);

-- 按台账对象和已发布修订定位一条原始观察，避免从全域历史中逐个扫描。
CREATE INDEX connector_job_observation ON security_platform.connector_jobs (object_ref, view_version)
    WHERE processing = 'published';
