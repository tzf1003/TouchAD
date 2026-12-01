-- 0004：Phase 3 资产台账（#24，ARCHITECTURE.md §5.2）。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。
--
-- 「LDAP 计算机对象」与「实际在线设备」是两个维度，分开存放：
--   * assets.dir_* 是目录里的对象状态（来自 LDAP 同步；手工录入的设备没有这些列的意义，dir_state 为空串）；
--   * asset_probes 是实测的在线/端口状态（#25 写入；本迁移只建表，#24 不写它）。
-- assets.authorization 给 #26（设备授权清单）预留，默认 unauthorized；#24 不提供修改它的接口。

CREATE TABLE assets (
    id              TEXT PRIMARY KEY,
    project_id      TEXT NOT NULL REFERENCES projects(id),
    source          TEXT NOT NULL CHECK (source IN ('ldap', 'manual')),   -- 记录的来源：目录同步 | 手工/CSV 录入
    domain_id       TEXT REFERENCES domains(id) ON DELETE SET NULL,      -- 域被删除后资产保留，域名在 domain_name 里
    domain_name     TEXT NOT NULL DEFAULT '',
    hostname        TEXT NOT NULL,
    fqdn            TEXT NOT NULL DEFAULT '',
    ip              TEXT NOT NULL DEFAULT '',
    ou              TEXT NOT NULL DEFAULT '',                             -- 所在容器/OU 的 DN（对象的父 DN）
    dn              TEXT NOT NULL DEFAULT '',
    object_guid     TEXT NOT NULL DEFAULT '',                             -- 小写 GUID 文本；目录同步的稳定键（DN 会随移动/改名变化）
    sid             TEXT NOT NULL DEFAULT '',
    os              TEXT NOT NULL DEFAULT '',
    os_version      TEXT NOT NULL DEFAULT '',
    last_logon      TEXT,                                                 -- lastLogonTimestamp（约 14 天才同步一次，不是在线状态）
    note            TEXT NOT NULL DEFAULT '',
    authorization   TEXT NOT NULL DEFAULT 'unauthorized' CHECK (authorization IN ('unauthorized', 'authorized')),                 -- 授权管理状态（#26）：unauthorized | authorized
    dir_state       TEXT NOT NULL DEFAULT '' CHECK (dir_state IN ('', 'present', 'deleted')),
    dir_enabled     INTEGER NOT NULL DEFAULT 0,
    dir_is_dc       INTEGER NOT NULL DEFAULT 0,
    dir_when_changed TEXT,                                                -- 目录对象最近一次变更（whenChanged）
    dir_usn         TEXT NOT NULL DEFAULT '',                             -- uSNChanged（仅对同一台域控可比）
    dir_deleted_at  TEXT,                                                 -- 同步发现对象从目录消失的时间
    dir_synced_at   TEXT,                                                 -- 最近一次从目录核对到该对象的时间
    field_meta      TEXT NOT NULL DEFAULT '{}',                           -- JSON：{字段: {source: ldap|manual|probe, at: 时间}}
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

-- 同一个域里同一个目录对象只对应一条资产。
CREATE UNIQUE INDEX assets_dir_object ON assets(project_id, domain_id, object_guid) WHERE object_guid <> '';
-- 手工录入的设备以主机名（不区分大小写）在项目内唯一。
CREATE UNIQUE INDEX assets_manual_hostname ON assets(project_id, hostname COLLATE NOCASE) WHERE source = 'manual';
CREATE INDEX assets_project_hostname ON assets(project_id, hostname COLLATE NOCASE);
CREATE INDEX assets_project_domain ON assets(project_id, domain_id);

CREATE TABLE asset_tags (
    project_id TEXT NOT NULL REFERENCES projects(id),
    asset_id   TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL COLLATE NOCASE,
    PRIMARY KEY (asset_id, tag)
);
CREATE INDEX asset_tags_project_tag ON asset_tags(project_id, tag);

CREATE TABLE asset_favorites (
    project_id TEXT NOT NULL REFERENCES projects(id),
    asset_id   TEXT PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL
);
CREATE INDEX asset_favorites_project ON asset_favorites(project_id);

-- 探测结果（#25 写入）：只追加，每台设备的最近一条代表当前的「实际在线」状态。
CREATE TABLE asset_probes (
    id         TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    asset_id   TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    probed_at  TEXT NOT NULL,
    online     INTEGER,                              -- NULL = 未能判断
    detail     TEXT NOT NULL DEFAULT '{}'            -- JSON：端口与协议握手结果等（#25 定义）
);
CREATE INDEX asset_probes_latest ON asset_probes(asset_id, probed_at DESC);

-- 目录同步的增量水位：每个域一行。
CREATE TABLE asset_sync_state (
    project_id        TEXT NOT NULL REFERENCES projects(id),
    domain_id         TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    server            TEXT NOT NULL DEFAULT '',      -- 上次所连域控的 dnsHostName（仅展示）
    invocation_id     TEXT NOT NULL DEFAULT '',      -- 域控的复制身份（invocationId，退回 dsServiceName）：USN 只在同一身份下可比
    max_usn           INTEGER NOT NULL DEFAULT 0,    -- 同步开始前读到的 highestCommittedUSN（在 invocation_id 那台域控上）
    last_full_at      TEXT,
    last_sync_at      TEXT,
    last_result       TEXT NOT NULL DEFAULT '{}',    -- JSON：上次同步的统计
    PRIMARY KEY (project_id, domain_id)
);
