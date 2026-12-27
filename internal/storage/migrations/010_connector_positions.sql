-- 一个快照内已提交的每一页起点都不可重复使用。当前页原文重投仍由最近断点单独确认。
CREATE TABLE security_platform.connector_positions (
    enterprise_id uuid NOT NULL,
    instance_id text NOT NULL,
    domain_id text NOT NULL,
    source_epoch text NOT NULL,
    database_id text NOT NULL,
    snapshot text NOT NULL,
    page_cursor text NOT NULL,
    PRIMARY KEY (enterprise_id, instance_id, domain_id, source_epoch, database_id, snapshot, page_cursor),
    FOREIGN KEY (enterprise_id, instance_id, domain_id) REFERENCES security_platform.connector_checkpoints
);

-- 旧版只保留最后一页，只有末次提交仍是第一页的快照能证明没有遗漏更早位置。
INSERT INTO security_platform.connector_positions
    (enterprise_id, instance_id, domain_id, source_epoch, database_id, snapshot, page_cursor)
SELECT enterprise_id, instance_id, domain_id, source_epoch, database_id, snapshot, page_cursor
FROM security_platform.connector_checkpoints WHERE page_cursor = '';
