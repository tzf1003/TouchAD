# SSH 靶机（#28）

隔离的 OpenSSH 容器，供 `internal/protocol/sshx` 与 `internal/service/sshconn` 的集成测试（`-tags integration`）使用。
**口令与私钥都是公开的测试凭据，仅用于隔离的实验环境，不要用于任何真实设备。**

| 服务 | 本机端口 | 用途 |
|---|---|---|
| `ssh-target` | 127.0.0.1:12222 | 口令 / 私钥认证、命令执行、PTY 与窗口调整、取消、TOFU |
| `ssh-rotate` | 127.0.0.1:12223 | 协议层「主机密钥变更」测试（`rotate-hostkey.sh` 轮换主机密钥） |
| `ssh-rotate-svc` | 127.0.0.1:12224 | 服务层「TOFU → 变更阻断 → 显式替换」测试 |

三个服务共用一个镜像，各自独立生成主机密钥，测试互不影响。

## 账号

- 用户 `touchad`，口令 `touchad-lab-pw`。
- 私钥每次容器启动时生成（不入库），位于容器内 `/etc/touchad-lab/`：`id_ed25519`（无口令）、`id_rsa`（无口令）、`id_ed25519_enc`（口令 `lab-key-pass`）；测试经 `docker compose cp` 取出。

## 使用

```sh
docker compose -f deploy/ssh-lab/compose.yaml up -d --build --wait
go test -tags integration ./internal/protocol/sshx ./internal/service/sshconn
docker compose -f deploy/ssh-lab/compose.yaml down -v
```

靶机没起来时测试自动跳过；`TOUCHAD_REQUIRE_LAB=1`（CI）则失败，防止静默没测。

## 手动换主机密钥

```sh
docker compose -f deploy/ssh-lab/compose.yaml exec -T ssh-rotate rotate-hostkey.sh
```

之后再用已固定该主机的连接器连接，应被阻断并提示主机密钥变更。
