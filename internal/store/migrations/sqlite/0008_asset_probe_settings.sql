-- 0008：在线探测的项目级设置（#25，ARCHITECTURE.md §6.4）。
-- 每个项目至多一行；没有行时按默认值处理：启用、间隔 1800 秒（30 分钟）。
-- 写入只动本表，不碰资产与授权列。间隔的下限 300 秒、上限 86400 秒。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。

CREATE TABLE asset_probe_settings (
  project_id TEXT PRIMARY KEY REFERENCES projects(id),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  interval_sec INTEGER NOT NULL DEFAULT 1800 CHECK (interval_sec BETWEEN 300 AND 86400),
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
