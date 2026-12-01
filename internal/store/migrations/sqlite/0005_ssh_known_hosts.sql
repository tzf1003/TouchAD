-- 0005：Phase 3 的 SSH 已知主机（TOFU 固定的主机公钥，ARCHITECTURE.md §5.2 / §6.3）。
-- 已应用的迁移不得修改（schema_migrations 记录 checksum）；变更请新增迁移。
-- 每个 (项目, 主机, 端口) 至多一把已固定的主机公钥；变更必须经显式替换（高风险+审计），不会被连接过程静默覆盖。

CREATE TABLE ssh_known_hosts (
    id                 TEXT PRIMARY KEY,
    project_id         TEXT NOT NULL REFERENCES projects(id),
    host               TEXT NOT NULL,              -- 规范化：小写、去尾点
    port               INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    key_type           TEXT NOT NULL,              -- 如 ssh-ed25519
    public_key         BLOB NOT NULL,              -- 线格式公钥（ssh.PublicKey.Marshal）
    fingerprint_sha256 TEXT NOT NULL,              -- "SHA256:<base64 无填充>"，与 OpenSSH 一致
    created_by         TEXT NOT NULL,              -- 首次确认信任的操作者
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    UNIQUE (project_id, host, port)
);
