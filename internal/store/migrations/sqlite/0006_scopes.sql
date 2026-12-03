-- 0006：设备授权清单与范围（#26，docs/plans/P3-4-device-scope.md §2.1）。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。
--
-- domain_scopes：域级范围开关（域门）。某项目里只有存在这一行的域，其目录设备才可能被授权。
-- host_scopes：项目里的范围规则，四种 kind：
--   * asset    ：单台资产的显式授权（asset_id 必填，domain_id 为空，pattern 为空）；
--   * ou       ：OU/DN 子树（必须绑定域，pattern 为 DN）；
--   * hostname ：主机名模式（domain_id 可空，空表示所有已开门的域；pattern 为模式）；
--   * cidr     ：网段（domain_id 可空；pattern 为规范化后的前缀，如 10.0.0.0/8）。
-- effect：allow 放行，deny 排除；deny 优先于 allow（§2.2）。
-- 规则不可编辑（改动 = 删除 + 新建），所以这里没有 updated_at。

CREATE TABLE domain_scopes (
    project_id  TEXT NOT NULL REFERENCES projects(id),
    domain_id   TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    note        TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (project_id, domain_id)
);

CREATE TABLE host_scopes (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id),
    kind        TEXT NOT NULL CHECK (kind IN ('asset', 'ou', 'hostname', 'cidr')),
    effect      TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    -- ou 必填；hostname/cidr 可空（空表示所有域）；asset 行为空（资产的域由 assets 表决定，域删除时由服务层清理）。
    domain_id   TEXT REFERENCES domains(id) ON DELETE CASCADE,
    asset_id    TEXT REFERENCES assets(id) ON DELETE CASCADE,
    pattern     TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    CHECK ((kind = 'asset') = (asset_id IS NOT NULL)),
    CHECK ((kind = 'asset') = (pattern = '')),
    CHECK (kind <> 'ou' OR domain_id IS NOT NULL),
    CHECK (kind <> 'asset' OR domain_id IS NULL)
);

-- 同一台资产只有一条授权行（显式授权或排除都体现在 effect 上，见服务层 SetAuthorized）。
CREATE UNIQUE INDEX host_scopes_asset ON host_scopes(project_id, asset_id) WHERE kind = 'asset';
-- 同一类规则的重复定义只保留一条。
CREATE UNIQUE INDEX host_scopes_rule ON host_scopes(project_id, kind, effect, IFNULL(domain_id, ''), pattern) WHERE kind <> 'asset';
CREATE INDEX host_scopes_project ON host_scopes(project_id);

-- 按 IP 查找同 IP 资产（§2.5：同一 IP 的两台资产互不借用授权；探测回填与冲突检查用）。
CREATE INDEX assets_ip ON assets(project_id, ip) WHERE ip <> '';

-- 0006 之前没有任何写入口能把资产设为 authorized，但授权状态必须等于「按规则重算的结果」，且此时没有任何规则，
-- 所以升级时把已有行全部清零。0006 尚未随任何发布版本应用，因此可以在此修正。
UPDATE assets SET authorization = 'unauthorized' WHERE authorization <> 'unauthorized';
