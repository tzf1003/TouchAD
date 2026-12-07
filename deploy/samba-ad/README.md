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

## 域控

三者共用镜像，各自是独立的同名域（互不相通）。区别见下表的「配置」列（即 `ldap server require strong auth` 的取值），`dc-rotate` 另外支持证书轮换：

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
- Kerberos KDC：`127.0.0.1:10088`（strict）/ `11088`（lenient）/ `12088`（rotate），TCP 与 UDP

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

## Phase 2 数据（#22）

只有 `dc-strict` 在首次启动时预置（`SEED_PHASE2=1`，由 `seed.sh` 调 `seed-phase2.sh`）；`dc-lenient` / `dc-rotate` 只有基础数据。
脚本按段幂等（每段用该段最后一个对象作哨兵，对象逐个判断，中途失败后重跑会补齐缺的；临时打开的架构开关用 `trap` 还原），冷启动约 40 秒（其中 5000 个对象约 20 秒，经 `ldbadd --nosync` 直写 `sam.ldb`），
重跑约 2 秒：`docker compose -f deploy/samba-ad/compose.yaml exec dc-strict seed-phase2.sh DC=lab,DC=touchad,DC=test`。
`p2-helpdesk`/`p2-limited`/`p2-secret-reader`/`p2-nested` 的口令是公开的测试口令 `TouchAD-Lab-User1!`，仅限本隔离环境；`p2-target1..3`（委派范围内的改动目标）建出时没有口令（UAC 544，`PASSWD_NOTREQD`），由测试按需重置。

| 数据 | 位置（`OU=P2Lab,DC=lab,DC=touchad,DC=test` 下，大 OU 除外） | 用途 |
|---|---|---|
| 5000 个 contact | `OU=P2Bulk`（根下） | 分页与截断（`P2Bulk` 也由集成测试在缺失时补建） |
| 嵌套组 | `OU=Groups`：`P2-Nest-L1…L4` 逐层嵌套，`p2-nested` 在最内层；`P2-Cycle-A/B` 互为成员 | `IN_CHAIN` 嵌套展开；环不死循环 |
| 大成员组 | `OU=Groups`：`P2-BigGroup`（1600 个成员） | 大成员组能完整读出、不被截断。注意 Samba **不**像 Windows 那样按 1500 分段返回（`member` 与 `member;range=0-*` 都一次返回全部），所以这里测不到 `ldapx.ReadEntry` 的范围续取：它由 `internal/protocol/ldapx/rangeread_test.go` 的 fake 覆盖，真实 Windows DC 的覆盖记在 #82 |
| 超大成员组 | `OU=Groups`：`P2-HugeGroup`（6000 个成员：5000 个在 `OU=P2Bulk`，另 1000 个在 `OU=P2HugeMembers`，末尾成员 `CN=huge00999`） | LDIF 导出完整性（#86）：一次导出 6000 个成员、无 `;range=` 残留、可再预览。Samba 同样不分段，续取逻辑由 `internal/service/directory/ldif_range_test.go` 的 AD 分段模拟覆盖 |
| 计算机 | `OU=Computers`：`P2-WIN10`/`P2-WIN11`/`P2-SRV2012`/`P2-SRV2019`/`P2-SRV2022`/`P2-LINUX`/`P2-MAC`/`P2-NOOS`/`P2-DISABLED` | 不同 `operatingSystem`/版本、无 OS 属性、已禁用 |
| GPO | `{7A1B2C3D-0022-4A22-9A22-0000000000B1}` “P2 Baseline Policy”（启用，链接强制）、`…B2` “P2 Disabled Policy”（配置与链接都禁用），链接在 `OU=Policy` | GPO 视图的启用/强制/禁用状态（链接**不**放在 `OU=Corp`，`TestLabGPOsMatchSambaTool` 会改它） |
| 委派账号 | `OU=Accounts`：`p2-helpdesk` 只在 `OU=Delegated` 下对用户有重置口令与改 `description`/`telephoneNumber`/`pwdLastSet`/`lockoutTime` 的权限；`p2-limited` 是没有任何委派的普通域用户；`p2-target1..3` 在 `OU=Delegated` | 权限不足（`directory.write_access_denied`）与委派范围内成功 |
| 机密属性 | `OU=Secrets`：`P2-LAPS01`（`ms-Mcs-AdmPwd`、`ms-Mcs-AdmPwdExpirationTime`）、`P2-BITLOCK01` 下的 `msFVE-RecoveryInformation`（`msFVE-RecoveryPassword`）；`p2-secret-reader` 对该 OU 有读权限 | 屏蔽、`RevealSecret`、目录对无权账号隐藏机密属性（ARCHITECTURE §8.3）。值是假数据 |

Samba 不带 LAPS 架构：脚本用 `dsdb:schema update allowed = yes` 临时放开，向架构加 `ms-Mcs-AdmPwd`（机密位 `searchFlags` 904）与到期时间两个属性并挂到 `computer` 类，
结束后立刻撤回该开关。`msFVE-RecoveryPassword` 是 Samba 自带的机密属性。Windows 的 `msLAPS-*` 没有预置。

对应的集成测试：`internal/service/directory/integration_phase2_test.go`（`TestLabPhase2*`）。

## 排错

- `docker compose ... logs dc-strict`：看 provision 与 seed 输出。
- 改 `entrypoint.sh` 的 provision 参数后需 `down -v` 重建卷（域只在首次启动时创建）。
- 容器里需要 `SYS_ADMIN`（Samba 的 xattr 支持）；只在本机 compose 里授予。
