-- 0007：设备连接配置（#26 PR-A3，docs/plans/P3-4-device-scope.md §10.2；ROADMAP #27/#28/#29 的前置）。
-- 每台资产至多一条：远程管理的协议、端口、WinRM 传输与认证、额外信任的 CA、跳过校验、默认凭据。
-- 本表不含任何主机地址、realm 或 KDC：拨号地址只来自台账（经 Guard.AuthorizeDial），realm/KDC 只来自域。
-- 写入只动本表，不碰 assets.authorization（授权列只由 SetAuthorization 写）。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。

CREATE TABLE device_conns (
  project_id TEXT NOT NULL REFERENCES projects(id),
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  protocol TEXT NOT NULL CHECK (protocol IN ('ssh', 'winrm')),
  port INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
  winrm_https INTEGER NOT NULL DEFAULT 0 CHECK (winrm_https IN (0, 1)),
  winrm_auth TEXT NOT NULL DEFAULT '' CHECK (winrm_auth IN ('', 'ntlm', 'kerberos', 'basic')),
  skip_verify INTEGER NOT NULL DEFAULT 0 CHECK (skip_verify IN (0, 1)),
  ca_pem TEXT NOT NULL DEFAULT '',
  default_credential_id TEXT REFERENCES credentials(id),
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (project_id, asset_id),
  -- SSH 行不得带 WinRM 字段（它们只对 WinRM 有意义）。
  CHECK (protocol = 'winrm' OR (winrm_https = 0 AND winrm_auth = '' AND skip_verify = 0 AND ca_pem = '')),
  -- WinRM 行必须声明认证方式。
  CHECK (protocol = 'ssh' OR winrm_auth <> ''),
  -- Basic 认证只允许在 HTTPS 上（target.go：AuthBasic 只允许 HTTPS）。
  CHECK (winrm_auth <> 'basic' OR winrm_https = 1),
  -- 跳过证书校验只对 HTTPS 有意义。
  CHECK (skip_verify = 0 OR winrm_https = 1)
);
