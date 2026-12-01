# Spike：WinRM / PSRP 选型与 CI Windows 本机靶机（#23）

> 状态：**方案③ 已由负责人确认（2026-12-01，#23）**；§1 保留三方案对比作为决策记录。原型代码：`internal/protocol/winrm/`；靶机脚本：`deploy/windows-ci/setup-winhost.ps1`；CI job：`winhost`。
> 实测日期 2026-12-01；所有数字都来自真实 Windows（CI `windows-latest` 本机、本机域实验环境 `deploy/windows-lab`），不含模拟数据。

## 1. 结论（给负责人）

**结论（已由负责人确认，2026-12-01，#23）：方案③ 先不做 PSRP**——Phase 3/4 用 WinRS + `powershell -EncodedCommand` 输出 JSON 满足「执行与结构化查询」，交互式终端走 OpenSSH（ConPTY）；传输层按「将来可在其上接 PSRP」设计，真有需要再走方案②（自研最小子集，建在 `go-psrpcore` 之上）。

| | ① 接现有开源 Go PSRP（`smnsjas/go-psrp`） | ② 自研最小 PSRP（以 `go-psrpcore` 为协议核心，自带 WS-Man 传输） | ③ 不做 PSRP：WinRS + `-EncodedCommand` + JSON（**已确认**） |
|---|---|---|---|
| 能力 | 完整 runspace/pipeline/流/输入 | 会话、管道、流式输出、输入、终止 | 执行脚本、取 JSON、流式 stdout/stderr、取消；无 runspace 复用、无对象流/Progress |
| 对 Phase 3/4 的影响（**粗估**，±50%，依据见下） | 省协议工作，但要**包装/打补丁**：见下 | +3~4 人周（PSRP 分片/CLIXML/运行空间池 + 真机互操作测试），#27/#29 各 +1 周 | 基本不增加：#27 的传输层即原型；#29/#31/#33/#34 各写一段 PowerShell + JSON 解析 |
| 风险 | 单维护者、2025-12 创建、无 tag、**开箱不能编译**（需手工 pin `go-psrpcore` 伪版本）；NTLM 在 5985 上不封装（`AllowUnencrypted=false` 下 401）；无自定义 TLS 钩子（不能做 SPKI 固定）、krb5 只认文件路径；无法满足 §6.1/§6.2 的安全约定 | 协议复杂、互操作坑多（Windows 5.1 vs 7、SecureString、Progress/Host 回调）；`go-psrpcore` 同样是单维护者无 tag，需 vendoring 并锁定提交 | 每次执行起新 powershell 进程（有进程启动开销，未单独测量）；输出靠 JSON（`ConvertTo-Json`），大对象需自己限深度与分页；无「保持变量的会话」 |
| 许可证 | MIT | MIT（`go-psrpcore`，仅依赖 `google/uuid`） | Apache-2.0（`masterzen/winrm`）+ 自有代码 |

**工作量对比的前提**：无论选哪个，**WinRM 传输层都建议自己掌握**（理由见 §4：Receive 超时 Fault 在 Kerberos 路径未处理、请求被互斥锁串行化、krb5 配置只能是文件、TLS/通道绑定没有扩展点——不是「Kerberos 完全不能用」，见 §4.2），这部分约 +2 人周计入 #27，三个方案共有，不是 PSRP 的增量。

**人周估算的依据（均为粗估，未做详细设计，误差按 ±50% 看）**：
- 传输层 +2 人周：原型传输/客户端约 600 行 Go；Kerberos GSS Wrap/Unwrap（AES-SHA1）参考实现 `masterzen/kerberos_gss.go` 约 600 行；加上 NTLM/Kerberos 封装、超时 Fault 处理、侧连接取消、域环境实测，按「每百行含测试约 1 天、真机联调占一半」估。
- PSRP（方案②）+3~4 人周：`go-psrpcore` 已含约 9.6k 行协议核心（分片、CLIXML、运行空间池、41 类消息），工作量主要在把它接到我们的 WS-Man 传输、SecureString/Host 回调、Windows PowerShell 5.1 与 7 的互操作测试矩阵；无同类项目历史数据，纯属经验估计。
- #27/#29 各 +1 周：方案②下会话/管道生命周期与终端回调的额外接线，同样是经验估计。

**决定记录**：负责人已确认接受「Phase 3/4 不做完整 PSRP」（方案③，2026-12-01）。若将来要求「必须有交互式 PowerShell 运行空间/对象流」，则改走②，并把 #27 / #29 工期各 +1 周、另加 PSRP 互操作测试（winhost + winlab）。①不采用：它不满足本项目的传输安全约定，补丁量不亚于②。

## 2. 原型：`internal/protocol/winrm`

| 文件 | 作用 |
|---|---|
| `target.go` | `Target`（Host/Addr/Port/HTTPS/Auth/凭据/Realm/KDCs/TLS/OperationTimeout）与 `Validate`：**Basic 只允许 HTTPS**；Kerberos 需要 FQDN、realm、KDC（SPN `HTTP/<FQDN>`，不能用 IP）；不接受哈希 |
| `client.go` | `New(Target)`、`Run`（cmd.exe）、`RunPowerShell`/`EncodePowerShell`（`powershell.exe -NoProfile -NonInteractive -EncodedCommand`；NTLM 要求消息加密且 `MinimumKeyBits=128`）、`QueryJSON`/`QueryJSONArray`（输出上限 8 MiB、去 BOM/CLIXML）、`PSQuote`（脚本字面量转义；含 NUL 返回 `ErrInvalidPSString`；`script` 参数须是可信代码，外部值只能经 `PSQuote` 嵌入）；输出超限时**继续读取并丢弃**、取消命令并返回 `ErrOutputTooLarge`（masterzen 经 `io.Pipe` 写 writer，writer 报错或不读会让其永久阻塞，必须始终排空），`Run` 的 writer 错误同理只记录不回传；ctx 取消 → WS-Man Signal(terminate)；错误只做"去二进制体、保留 SOAP Fault 文本"的清理，**产品化时必须再过 `internal/redact`** |
| `https.go` | 5986 传输：复用 `certpin`（pin → 仅 SPKI；`SkipVerify`；否则 CA 链）；NTLM 用 `go-ntlmssp` 协商器，Basic 用头；`Addr` 覆盖拨号地址，`Host` 作 TLS ServerName；`Post` 的请求绑定到 `Client.Close` 取消的 context（`winrm.Transporter` 接口没有 ctx 参数，单次命令的取消走 WinRS Signal） |
| `*_test.go` | 单测（`target_test.go`、`client_test.go`）；`livesuite_test.go` 共用用例（认证/退出码/stdout-stderr 分流/PowerShell 结构化输出/流式/取消并核对远端进程消失/并发）；`winhost_test.go`（CI 本机）；`winlab_test.go`（域） |

HTTP 5985 的 NTLM 与 Kerberos 直接使用 `masterzen/winrm` 的消息级加密（`application/HTTP-SPNEGO-session-encrypted`）；这是原型的权宜做法，**#27 起应替换**（§4、§6）。

## 3. 实测结果

### 3.1 CI `windows-latest` 本机（`-tags winhost`，非域，localhost）

| 项 | 结果 |
|---|---|
| 5985 HTTP + NTLM 消息加密（服务端 `AllowUnencrypted=false`） | 通过：认证、`echo`/`whoami`、退出码、流式（首块 +0.76s 到达，共 3 块）、取消、并发 |
| 5986 HTTPS + Basic + 自签证书作 CA | 通过 |
| 5986 HTTPS + NTLM + **SPKI 固定** | 通过；固定值不符 → 拒绝且**不回退**到 CA/跳过校验；未受信自签证书 → 拒绝（断言 `x509.UnknownAuthorityError`） |
| 明文通道 | HTTP 5985 上不加密的 Basic / NTLM 请求被服务端拒绝（`AllowUnencrypted=false`）；客户端 `Validate` 也拒绝 HTTP 上的 Basic |
| OpenSSH（口令 + 固定 ed25519 主机密钥，`x/crypto/ssh`） | 通过：`whoami`、退出码 5；主机密钥不符 → 拒绝 |
| 取消（`Start-Sleep 600`，另开独立会话核对 `Win32_Process`） | 远端进程确实被杀；**取消延迟≈`OperationTimeout`**（5s 时 4.4s 返回、4.9s 进程消失，见 §4.3） |
| 首次 WinRS 调用 | 新 runner 上冷启动 **13–26s**（多次 CI 观测范围；撞 5s OperationTimeout，服务端回 `OperationTimeout` Fault）。测试先用 60s 超时预热；产品里创建 shell/起命令的**连接超时按 ≥60s 设计**，只有 Receive 轮询用短超时 |
| 并发 | 同一 Client 上 2 条 3s 命令总耗时 ≈3.3s（有重叠，测试断言 3s ≤ 总耗时 ≤ 5.5s）：互斥锁串行化的是单次 HTTP 往返而非整条命令，它影响的是**取消/stdin 这类控制消息的延迟**，不是吞吐 |

### 3.2 本机域实验环境（`-tags winlab`；域账号；共用环境，只新建并已删除测试账号 `spk23`）

| 项 | 结果 |
|---|---|
| 5985 + NTLM（域管理员 `WINLAB\Administrator`），DC | 通过；取消后远端进程消失（延迟≈13–15s，受 §4.3 影响） |
| 5985 + **Kerberos**（域账号 `spk23`，IT-Admins ⇒ 成员机本地管理员），成员机 `wlws1.win.touchad.test` | **部分通过**：认证、执行、流式通过（`whoami = winlab\spk23`）；取消能杀掉远端进程（≈11–13s 后消失）但 `Run` 返回的是 HTTP 500 错误；`OperationTimeout=3s` 时取消/并发用例因 §4.4 失败 |
| 域管理员 `Administrator` 经 masterzen Kerberos | **失败**：`KDC_ERR_PREAUTH_FAILED`。**根因已查清（本 PR 复测）**：该账号的 AES 盐不是默认的 `REALM+用户名`，而是 `WLDC1Administrator`（KDC 在 ETYPE-INFO2 里返回；账号在升级为域控前设的密码，KVNO=1）。`masterzen/winrm` 写死 `client.AssumePreAuthentication(true)`，跳过 ETYPE-INFO2 发现、直接用默认盐推密钥，所以对**盐非默认的账号**失败；普通账号（`spk23`/`alice`，盐 `WIN.TOUCHAD.TESTalice`）正常。直接用 gokrb5：不设 assume → 成功；设 assume + AES256/AES128 → `PREAUTH_FAILED`；设 assume + 仅 RC4 → 成功（RC4 无盐，**不采用**）。同一账号用本仓库 `kerb.Login`（不假设预认证）成功。**机制（gokrb5 v8.4.4 源码核对）**：`client/ASExchange.go` 在 `KDC_ERR_PREAUTH_REQUIRED` 与 `KDC_ERR_PREAUTH_FAILED` 时都会带 e-data 重试一次；但 `client/client.go` 的 `Key()` 只在错误码为 `KDC_ERR_PREAUTH_REQUIRED` 时才用 e-data（ETYPE-INFO2）里的盐推密钥，`PREAUTH_FAILED` 则退回默认盐。assume 模式首次请求直接带预认证数据，盐非默认时 KDC 返回的总是 `PREAUTH_FAILED`，所以重试仍用默认盐，永远失败。 |
| 普通域用户 `alice`（非管理员） | Kerberos 取票据成功；WinRM 返回 HTTP 401（无远程管理权限，符合预期） |
| 域环境 WinRM 服务认证面 | 成员机：Negotiate/Kerberos 开，Basic 关，`CbtHardeningLevel=Relaxed` |

## 4. `masterzen/winrm`（Apache-2.0，无 tag；原型锁定 `d693523ae428`）评估

1. **能力**：WinRS cmd shell；NTLM 与 Kerberos 消息级加密、CredSSP、HTTPS；`RunWithContext` 流式写 stdout/stderr，取消发 Signal(terminate)。**没有 PSRP。**
2. **Kerberos 在真实 AD 上基本可用，但有一类账号失败、且不可扩展**（**不是「不可用」**）：普通域账号 `spk23` 认证/执行/流式成功；仅盐非默认的账号（如本环境内置 `Administrator`）因写死的 `AssumePreAuthentication(true)` 失败（§3.2，根因已查清，修复要么改库、要么自有传输走 `kerb.Login` 的非 assume 路径）。另外：krb5 配置只能是**文件路径**（违背本项目「内存构造 krb5 配置、不读系统 krb5.conf」约定，原型用 0600 临时文件绕开；`KrbCCache` 路径未测）；只支持密码，**没有 TLS/通道绑定扩展点**，不接我们的 `kerb.Initiator`（CBT、AP-REP 校验）。
3. **串行化与取消延迟**：NTLM/Kerberos 传输都持互斥锁，**同一 Client 的所有请求串行**；一个挂起的 Receive 长轮询会挡住 stdin 与取消的 Signal，取消延迟 ≈ `OperationTimeout`。（改进思路，**未验证**：Signal 走第二条独立认证的连接，ShellId/CommandId 相同。）
4. **Kerberos 超时 Fault 未处理**：`kerberos.go` 把非 200 当致命错误，不解密密封的 SOAP Fault；于是正常的 Receive `OperationTimeout`（HTTP 500）会杀掉命令——`OperationTimeout=3s` 的 Kerberos 取消/并发用例复现。NTLM 路径没有该问题。
5. **其他**：无 TLS 自定义钩子（`Endpoint` 只有 `Insecure/CACert`），SPKI 固定要自己写传输（`https.go`）；`RunWithContext` 对 nil writer 会 panic（原型已兜底）；PowerShell 错误经 stderr 以 `#< CLIXML` 返回，需剥离；`NewEncryption("ntlm")` 的 `NTLMKeyExchangeOptions.MinimumKeyBits` 默认 0（接受任意强度），原型已设为 128；`Powershell()` 辅助函数生成的命令不带 `-NoProfile -NonInteractive`（原型用自己的 `EncodePowerShell`）；传递依赖 `goxpath`（2021 后无维护）、`simplexml`（2019 后无维护）；API 作者自述可能变动。
6. **结论**：作为「WinRS 命令层 + 参考实现」可用；**#27 的传输层建议自有，理由是 §4.2–§4.5 的具体缺陷（超时 Fault 未处理、串行锁、krb5 仅文件、无 TLS/CBT 扩展点；另有盐非默认账号失败），而不是"它对真实 AD 不可用"**：NTLM 封装用 `Azure/go-ntlmssp`（已在依赖里），Kerberos 封装用 `gokrb5` + `kerb.Initiator` 做 GSS Wrap/Unwrap（masterzen 的 `kerberos_gss.go` 约 600 行，AES-SHA1，EC=0/RRC=28，可作参考）。**这是三个 PSRP 方案共同的前置工作，估 +2 人周（粗估，依据见 §1；含 Windows 域实测）。** 自有传输落地后，`goxpath`/`simplexml` 随 masterzen 一并移除。

## 5. PSRP 选项的证据

- `smnsjas/go-psrp`（MIT，go 1.25，13.7k 行，依赖 go-krb5 fork / go-ntlm-cbt / go-winio / sspi）+ `go-psrpcore`（MIT，sans-IO，9.6k 行，仅 `google/uuid`）：协议覆盖完整，但**两者均无 tag、单维护者、2025-12 才创建**。实测：`go-psrp v0.2.0` 的 `go.mod` 与代码不匹配（需手工 pin `go-psrpcore@449d513eeaf0` 才编译）；对成员机 5985：`AuthNTLM` → 401（不做 NTLM 封装）、`AuthNegotiate` → `client does not have a define realm`（只吃 krb5.conf 文件）；只有 `InsecureSkipVerify`，无 SPKI 固定、无拨号钩子。故①不满足 §6.1/§6.2 的安全约定，且要 fork。
- `go-psrpcore` 是可复用的协议核心（运行空间池、管道、41 类消息、分片、CLIXML、SecureString），传输无关——方案②的合理基座，但需 vendoring 锁定提交并补互操作测试。
- 未做：PSRP 在 Windows 上的真机往返（因 ①/② 都需先有自有传输层）。若负责人选②，这是 #27/#29 的第一步验收。

## 6. 对后续工作的影响

- **#27**：传输层自有（§4.6）；`internal/protocol/winrm` 的 `Client`/`EncodePowerShell`/`QueryJSON` 作基础，底层 `masterzen/winrm` 替换；`remote.Session` 先实现 `Exec`（WinRS+JSON）与流式；会话池沿用 `internal/session`；超时分级（创建 shell 宽松、Receive 短、取消走侧连接）。
- **#28/#29**：交互式终端走 OpenSSH（ConPTY；**首次连接的主机密钥走 TOFU：指纹经 `access.Confirmer` 确认后持久化，之后变更即拒绝**，已记入 #28）；WinRS 只提供「行式 shell」（无 PTY：无全屏程序、无 Ctrl-C 信号语义以外的终端特性），文档与 UI 需如实标注；终端不启用 OSC 52。
- **命令行长度（约 8191 字符，cmd.exe 的限制）**：`-EncodedCommand` 是 UTF-16LE 再 base64，约放大 2.67 倍，脚本超过约 3 KB 就会超限。`EncodePowerShell` 在超过 8000 字符时返回 `ErrScriptTooLong`，不静默截断。分块方案（#27 实现）：① 大脚本先分块写入远端临时文件（每块 ≤3 KB，经 `Set-Content`/`Add-Content`，临时文件放用户 `$env:TEMP` 并在 finally 删除），再 `-File` 执行；② 或经 WinRS stdin 传脚本（`powershell -Command -`），不受命令行长度限制。脚本中的外部输入一律经 `PSQuote` 做单引号字面量转义（不拼接到双引号字符串）。
- **#31/#33/#34**：脚本 + `ConvertTo-Json -Depth N -Compress`；统一在 `internal/protocol/winrm` 提供 `QueryJSON`/`QueryJSONArray`（单元素数组不会被 PowerShell 展开成对象、输出上限 8 MiB、去 BOM/CLIXML），分页由调用方实现；敏感属性（LAPS/BitLocker/gMSA）不得经 JSON 回传（ARCHITECTURE §8.3）。
- **#32**：文件传输优先 SMB（`go-smb2`）；WinRS 仅作小文件兜底。
- **#35 与 CI**：`deploy/windows-ci/setup-winhost.ps1` + `winhost` job 复用，后续用例只加 `_test.go`。

## 7. runner 限制与必须放到 winlab 的用例

`windows-latest` runner：**不能重启**（不建域控）、**非域成员**（无 Kerberos/GPO/域账号/域用户组）、管理员权限一次性、网络出站受限；服务器 SKU 的 AD 角色不可用。必须在 `-tags winlab` 做：

1. Kerberos/Negotiate 认证 WinRM（含 SPN、票据过期/续期、跨域/信任）与 `CbtHardeningLevel=Strict` 的通道绑定；
2. 域账号/组的授权差异（本地管理员 vs `Remote Management Users`）；
3. 域 GPO 对 WinRM/防火墙/PowerShell 策略的影响（受限语言模式、Constrained Endpoint）；
4. 域控上的 DC 专属接口（AD 事件日志、NTDS 服务、DNS/SYSVOL 共享）；
5. 需要重启或脚本破坏性的用例（服务停止/重启类、重启后重连）；
6. SMB 的 Kerberos 认证与签名/加密协商（CI 本机仅能测 NTLM）。

## 8. 未验证与待办

- PSRP 真机往返；Signal 走独立连接的取消改进；Kerberos over HTTPS（Negotiate→Kerberos，无封装）；`Kerberos` 在成员机以外（DC 本机）的本地管理员授权；WinRM over HTTP 的 CredSSP（不计划支持）。
- 原型 Kerberos 经 `masterzen`：盐非默认的账号（如内置 `Administrator`）失败（§3.2 已查清根因），`KrbCCache` 路径、DC 本机本地管理员授权未测——**不应把该路径当作成品**，#27 用自有传输。
- 产品化时 `cleanErr`/SOAP Fault 文本须经 `internal/redact`；`service` 层在 #27 之前不得导入 `internal/protocol/winrm`（现状无人导入；由 #27 加 archtest 规则）。

## 9. #27 产品化时对原型遗留项的实测结果（winlab：成员机 `wlws1`，临时域账号 `tad27`⊂IT-Admins（测试后已删除）；域控 `wldc1`）

| 遗留项 | 处理 | 实测 |
|---|---|---|
| N7 Signal 的独立超时 | `signalTimeout`/`deleteTimeout` 各 10s，不叠加 `OperationTimeout`（原最坏 `OperationTimeout`+60s） | 单测（fake 传输）；NTLM/Kerberos 取消均在 100ms 级返回 |
| N8 writer 出错 | 输出端写失败 → 取消命令、之后只排空丢弃；写错误优先于 ctx 错误（`WriterError`） | 单测 |
| N9 超限后远端进程退出核对 | 取消/超限后继续 Receive 直到 Done；Signal 后 3s 仍未退出 → 旁路删 shell；核实不了返回 `ErrCancelUnverified` | **真机发现**：洪水输出后 PowerShell 不一定响应 Ctrl-C，在途 Receive 要等满 `OperationTimeout`；补上「宽限后旁路删 shell」后，NTLM 超限场景 38s → 约 6s 返回，远端进程约 2–3s 内消失 |
| N10 stderr 截断标记 | 截断时附标记 | 单测 |
| Signal 走旁路连接 | 实现（`Client.sideConn`） | NTLM：取消 Run 在取消后约 70ms 返回；Kerberos：约 80–120ms；远端进程 Kerberos 约 5–8s、NTLM 约 2–3s 内消失 |
| Kerberos 超时 Fault | 识别后 `conn.renew` 重建 GSS 上下文继续轮询 | 通过（原型下 `OperationTimeout=3s` 的取消/并发用例失败，现流式/取消均通过）；**同一 Client 的 Kerberos 并发命令不重叠**（2×3s 用时约 10s），约定为并发用多个会话 |
| 盐非默认账号 | 诊断码 `winrm.kerberos.salt_unsupported`（`kerb.Login` 成功而传输仍 PREAUTH_FAILED ⇒ 口令没错） | 内置 `Administrator` 实测命中该码 |
| `KrbCCache` | 不暴露、不支持 | 未验证（未实现） |
| 域 NetBIOS 名 | 实验环境 NTLM 要写 `WINLAB\user`，写成 DNS 首段 `win` 会被当本地账号查，普通域用户得到 401 | 测试 helper 已改（`TOUCHAD_WINLAB_NETBIOS`，默认 `WINLAB`） |
