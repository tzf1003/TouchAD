# Samba AD 靶场（隔离实验环境）

> **仅用于开发与 CI 集成测试。** 不要把它指向、或把里面的口令用在任何真实环境。
> 端口只绑定在 `127.0.0.1` 的高位端口，不占用本机 389/636/88，也不依赖 hosts/DNS。
> 镜像里的 CA 私钥在构建时即被丢弃；`ca.pem` 是公钥证书，不是秘密。

## 用法

```sh
docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait   # 首次构建约 4–6 分钟（apt 层），之后很快
go test -tags integration ./internal/protocol/... ./internal/service/...
docker compose -f deploy/samba-ad/compose.yaml down -v
```

没起靶场时集成测试默认**跳过**；设 `TOUCHAD_REQUIRE_LAB=1`（CI 已设）则改为失败，避免静默没测。

## 两个域控

两者共用镜像，是各自独立的同名域（互不相通），区别只在 `ldap server require strong auth`：

| 服务 | LDAP | LDAPS | GC | GC-SSL | KDC | 配置 | 用途 |
|---|---|---|---|---|---|---|---|
| `dc-strict` | 10389 | 10636 | 13268 | 13269 | 10088 | `allow_sasl_over_tls` | 明文上拒绝简单绑定与未签名 SASL；TLS 上可用（含 Kerberos/GSSAPI）。贴近 Windows「要求签名」 |
| `dc-lenient` | 11389 | 11636 | 11268 | 11269 | 11088 | `no` | 明文上也接受简单绑定。用来证明**客户端自己**不在明文连接上发口令 |
| `dc-rotate` | 12389 | 12636 | 12268 | 12269 | 12088 | `allow_sasl_over_tls` | 与 strict 相同，但**证书可在运行中轮换**（`rotate-cert.sh stage newkey\|samekey` → `activate` → 重启容器 → `reset` 还原）。只供证书固定（#60）的集成测试用，不影响其他用例 |

> Samba 默认值 `yes` 在 TLS 上也会拒绝未签名的 GSSAPI；go-ldap 没有 SASL 签名/封装，所以 `dc-strict` 选 `allow_sasl_over_tls`。
> 这是服务器侧配置差异，不是 Windows 域控的行为（Windows 在 TLS 上接受未签名的 GSSAPI，但可能要求通道绑定，见 ARCHITECTURE.md §6.2）。

## 域信息

- Realm `LAB.TOUCHAD.TEST`，NetBIOS `LAB`，基 DN `DC=lab,DC=touchad,DC=test`，DC 主机名 `dc1.lab.touchad.test`
- 连接时用 `Host=dc1.lab.touchad.test`（TLS 校验与 Kerberos SPN）+ `Addr=127.0.0.1:<端口>`（跳过 DNS）
- 管理员 `Administrator` / `TouchAD-Lab-Admin1!`；种子用户 `alice` `bob` `svc-ldap` `svc-http`（带 SPN）/ 已禁用的 `locked`，口令 `TouchAD-Lab-User1!`
- OU `Corp/{Users,Servers,Workstations,Groups}`，组 `IT-Admins`（bob）、`Developers`（alice、bob），计算机 `WS01`、`SRV01`
- Kerberos KDC：`127.0.0.1:10088`（strict）/ `11088`（lenient），TCP

## TLS 证书

Samba 自带的临时证书只有 CN、没有 SAN，Go 的主机名校验会拒绝。所以镜像构建时由 `gen-certs.sh` 生成靶场专用 CA 与带 SAN（`dc1.lab.touchad.test`、`localhost`、`127.0.0.1`）的服务器证书，并丢弃 CA 私钥。
测试经 `docker compose cp dc-strict:/etc/touchad-lab/tls/ca.pem` 取出 CA。

证书固定（pin）测试需要「服务器换证书」：`dc-rotate` 容器里的 `rotate-cert.sh` 生成自签名的新证书（换密钥 / 沿用密钥换发），`activate` 后重启容器让 Samba 重新加载，`reset` 还原出厂证书。pin 模式只比对叶证书公钥（SPKI SHA-256），不看证书链，所以自签名也能被固定。

## 「服务器没有收到 BindRequest」怎么证明

不靠服务器日志推断：测试里有一个本地 TCP 计数代理（`internal/protocol/ldapx/helpers_test.go` 的 `countingProxy`，仅在 `_test.go` 中），
逐帧解析客户端→服务器方向的 LDAPMessage，统计 BindRequest（应用类标签 0）与 StartTLS ExtendedRequest。验收用例：

- `TestLabLenientDCPlaintextSimpleBindRejectedClientSide`：宽松 DC、明文 389、简单绑定，默认策略下客户端拒绝（`ldap.bind.plaintext_refused`），代理看到 **0 个连接、0 个 BindRequest**；
  对照组开启「允许明文绑定」后代理能看到 BindRequest（证明计数有效）。
- `TestLabStartTLSFailureNeverBinds`：StartTLS 握手失败不降级、不发 Bind。
- `TestLabKerberosPlaintextRefusedByDefault`：Kerberos 在明文上同样默认拒绝，且拒绝前没有任何网络连接。

## 大规模数据

`seed.sh` 在末尾支持 `SEED_EXTRA=<可执行脚本>` 钩子（参数为基 DN），供 Phase 2（#22）追加 ≥5000 个对象；本 PR 只提供入口。

## 排错

- `docker compose ... logs dc-strict`：看 provision 与 seed 输出。
- 改 `entrypoint.sh` 的 provision 参数后需 `down -v` 重建卷（域只在首次启动时创建）。
- 容器里需要 `SYS_ADMIN`（Samba 的 xattr 支持）；只在本机 compose 里授予。
