-- 0002：Phase 2 的保存查询（LDAP Explorer，ARCHITECTURE.md §5.2）。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。

CREATE TABLE saved_queries (
    id         TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    domain_id  TEXT REFERENCES domains(id) ON DELETE CASCADE,   -- NULL = 对所有域可用
    name       TEXT NOT NULL,
    base_dn    TEXT NOT NULL DEFAULT '',                        -- 空 = 默认命名上下文
    scope      TEXT NOT NULL CHECK (scope IN ('base', 'one', 'sub')),
    filter     TEXT NOT NULL,
    attributes TEXT NOT NULL DEFAULT '[]',                      -- JSON：[属性名]
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (project_id, name)
);

CREATE INDEX saved_queries_project ON saved_queries (project_id, name);
