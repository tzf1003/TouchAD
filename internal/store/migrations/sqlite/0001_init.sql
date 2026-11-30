-- 0001：Phase 1 的全部表（ARCHITECTURE.md §5.1）。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,                 -- JSON
    updated_at TEXT NOT NULL
);

CREATE TABLE projects (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);

INSERT INTO projects (id, name, description, created_at)
VALUES ('default', '默认项目', 'Phase 1 的唯一项目；多项目隔离见 Phase 5', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

CREATE TABLE credentials (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id),
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,                -- password | kerberos_keytab | ssh_key …
    username    TEXT NOT NULL DEFAULT '',
    realm       TEXT NOT NULL DEFAULT '',
    ciphertext  BLOB NOT NULL,                -- 仅密文（AES-256-GCM 信封加密）
    nonce       BLOB NOT NULL,
    key_version INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (project_id, name)
);

CREATE TABLE domains (
    id                  TEXT PRIMARY KEY,
    project_id          TEXT NOT NULL REFERENCES projects(id),
    name                TEXT NOT NULL,
    dns_name            TEXT NOT NULL DEFAULT '',
    base_dn             TEXT NOT NULL DEFAULT '',
    netbios_name        TEXT NOT NULL DEFAULT '',
    servers             TEXT NOT NULL DEFAULT '[]',   -- JSON：[{host, addr?}]
    port                INTEGER NOT NULL DEFAULT 0,
    transport           TEXT NOT NULL CHECK (transport IN ('ldap', 'ldaps', 'starttls')),
    use_gc              INTEGER NOT NULL DEFAULT 0,
    auth_type           TEXT NOT NULL CHECK (auth_type IN ('simple', 'kerberos')),
    credential_id       TEXT REFERENCES credentials(id),
    realm               TEXT NOT NULL DEFAULT '',
    kdcs                TEXT NOT NULL DEFAULT '[]',   -- JSON
    tls_ca_pem          TEXT NOT NULL DEFAULT '',
    tls_skip_verify     INTEGER NOT NULL DEFAULT 0,
    allow_plaintext_bind INTEGER NOT NULL DEFAULT 0,  -- 明文 389 简单绑定，默认拒绝
    read_only           INTEGER NOT NULL DEFAULT 0,
    timeout_sec         INTEGER NOT NULL DEFAULT 10,
    naming_contexts     TEXT NOT NULL DEFAULT '[]',   -- JSON
    last_test_at        TEXT,
    last_test_status    TEXT NOT NULL DEFAULT '',
    last_test_error     TEXT NOT NULL DEFAULT '',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    UNIQUE (project_id, name)
);

CREATE INDEX idx_domains_project ON domains(project_id);
CREATE INDEX idx_credentials_project ON credentials(project_id);

-- 审计：只追加的哈希链。一次请求写两条记录：decision（Guard 判定）与 outcome（执行结果），共享 request_id。
CREATE TABLE audit_logs (
    seq         INTEGER NOT NULL UNIQUE,      -- 链内序号，从 1 连续
    id          TEXT PRIMARY KEY,
    request_id  TEXT NOT NULL,
    phase       TEXT NOT NULL CHECK (phase IN ('decision', 'outcome')),
    ts          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    project_id  TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id   TEXT NOT NULL DEFAULT '',
    domain_id   TEXT NOT NULL DEFAULT '',
    result      TEXT NOT NULL CHECK (result IN ('allowed', 'denied', 'ok', 'error', 'cancelled')),
    risk        TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '{}',   -- 已脱敏的规范化 JSON
    prev_hash   TEXT NOT NULL,
    hash        TEXT NOT NULL,
    CHECK ((phase = 'decision' AND result IN ('allowed', 'denied')) OR (phase = 'outcome' AND result IN ('ok', 'error', 'cancelled')))
);

CREATE INDEX idx_audit_ts ON audit_logs(ts);
CREATE INDEX idx_audit_request ON audit_logs(request_id);
CREATE INDEX idx_audit_action ON audit_logs(action);
CREATE INDEX idx_audit_domain ON audit_logs(domain_id);

-- 防止程序缺陷造成的误改（拿到数据库文件的攻击者可以删除触发器，所以篡改的发现依赖哈希链，见 ARCHITECTURE.md §8.1）。
CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs 只追加'); END;
CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs 只追加'); END;
