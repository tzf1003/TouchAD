# IPC 接口（Phase 1–2）

页面（前端）与 Go 后端之间的全部接口。**唯一权威是代码**：`frontend/src/mygo.ts` 由 `mygo generate` 生成并提交，CI 校验它与 Go 绑定一致；
本文说明约定与每个服务的语义。Go 侧每个绑定类型的导出方法清单由 `internal/ipc/surface_test.go` 锁定，新增导出方法必须同时更新那张清单与本文。

> 为什么要锁清单：MyGo 把绑定类型的**所有导出方法**都暴露给页面，而页面能调用全部绑定（ARCHITECTURE §2.2）。装配入口等内部方法因此做成包级函数（`AttachDomain(s, svc, actor)`），不是方法。

## 1. 约定

- **分层**：`internal/ipc` 只依赖 `internal/service/*` 与 `internal/access`（类型），不依赖 `protocol/*`、`store/*`（`internal/archtest` 检查）。服务层定义自己的类型，ipc 转成带 `json` 标签的 DTO。
- **启动顺序**：绑定在 `App.Run` 之前完成，数据库/钥匙串在 `WhenReady` 之后才打开。装配完成前调用任何方法都返回 `app.not_ready`（可重试）。
- **操作者**：页面**不传** actor。ipc 层固定使用本机操作者 `local:<用户名>`；将来多主体（MCP）由各自入口提供自己的 actor。
- **不返回机密**：口令只在 `CredentialService.Create/Update` 的入参里出现一次，之后无任何字段可读出它（也没有口令指纹；需要「是否设置过口令」时用后端状态而不是哈希）。
- **所有写操作**经 `access.Guard`（只读检查 → 策略 → 高风险原生确认 → 审计「决定」记录），完成后补「结果」记录（见 §4）。
- **纯文本**：目标环境来的字符串（LDAP 属性、主机名、错误详情）页面一律按文本渲染。

## 2. 错误：AppError

Go 返回的 `error` 经 `Mapper.Err` 统一编码成**单行 JSON** 放进错误消息，页面只经 `toAppError`（`frontend/src/lib/errors.ts`）读取：

```json
{"code":"ldap.tls.unknown_authority","message":"服务器证书不受信任（颁发者未知）","stage":"tls","hint":"在域设置里导入域的根 CA 证书","retryable":false}
```

- 原始错误（可能带路径/主机/内部细节）**只写本地日志**，且先经 `internal/redact`；页面只拿到上面的 5 个字段。
- 页面按 `code` 查本地化文案（`i18n` 目录里的 `err.<code>`），查不到才回退 `message`。
- `isCallError` 为假或消息不是该 JSON 时一律视为 `internal`。

### 错误码

| 前缀 | 码 | 含义 |
|---|---|---|
| 通用 | `internal` `cancelled` `timeout` `invalid_argument` `not_found` `conflict` `app.not_ready` | `app.not_ready` 与 `timeout` 可重试 |
| system | `system.external_url.invalid` `system.external_url.unavailable` | `SystemService.OpenExternal`：非 http(s)、超长（>2048 字节）或含控制/双向格式字符的地址直接拒绝；无窗口/未装配打开器时返回 unavailable |
| access（Guard 拒绝） | `access.read_only` `access.write_expired`（写模式已到期自动回只读） `access.domain_read_only` `access.out_of_scope`（远程动作的目标资产不在授权清单内，拨号前拒绝） `access.confirm_required` `access.confirm_declined` `access.confirm_busy` `access.confirm_rate_limited` `access.approver_required` `access.policy` `access.unknown_action` `access.actor` `access.audit_outcome_failed`（动作已执行但结果审计没写进去） | 用户取消原生确认 = `access.confirm_declined`，页面须把相关开关恢复原状并显示「已取消」 |
| credential | `credential.keystore_unavailable` `credential.in_use` `credential.decrypt_failed` | 钥匙串不可用时拒绝保存凭据 |
| domain | `domain.name_taken` `domain.pin_needs_tls` `domain.pin_no_such_host` `domain.pin_unchanged` `domain.pin_full` `domain.pin_changed` | pin 相关：明文域不能固定；主机不在服务器列表；公钥已固定；该主机已有 2 个 pin；确认框等待期间该主机的 pin 被别处改动（重新操作即可） |
| directory（#15；IPC 服务随 #16 绑定） | `directory.invalid_filter` `directory.access_denied` `directory.time_limit` `directory.read_failed` `directory.cursor_expired` `directory.too_many_cursors` `directory.not_sensitive` `directory.sensitive_filter` | `cursor_expired`：连接已重建或游标空闲过期，重新发起查询；结果数恰好是页大小整数倍时，最后会多出一页空页（`done=true`，服务器协议如此）；游标被淘汰/出错/超过总量上限时服务端会收到放弃分页请求；`sensitive_filter`：MCP 来源的过滤器引用了敏感属性，被 Guard 拒绝并审计 |
| directory（写，#17） | `directory.write_failed` `directory.write_conflict`（`objectGuid`/`whenChanged`/`uSNChanged` 与预期不符，重新读取后再改）`directory.write_invalid` `directory.write_password_attribute`（Guard 拒绝：通用属性编辑里的口令类属性只能经专门改密流程；LDIF 导入批次内放行，见 `Import`）`directory.password_derived_attribute`（导入里写 `supplementalCredentials`/`dBCSPwd`/`ntPwdHistory` 等目录派生口令材料，一律拒绝）`directory.laps_encrypted_attribute`（导入里写 `msLAPS-Encrypted*`——LAPS 客户端加密生成的口令密文，一律拒绝，提示改用目标机器上的 `Reset-LapsPassword`）`directory.write_protected`（命名上下文根等不可删/移动）`directory.write_access_denied` `directory.write_entry_exists` `directory.write_not_leaf` `directory.write_constraint` `directory.write_unwilling` `directory.write_schema` `ldap.write.outcome_unknown` | 写操作需已加密连接；`outcome_unknown`：请求已发出但没收到结果，目录是否应用未知，**先读回核对再决定是否重试**，不要盲目重试 |
| domain（审计） | `domain.audit_incomplete` | 动作已执行，但「结果」记录没能写进审计日志；连接测试不报错而是在结果里带 `auditFailed:true` |
| settings | `settings.key_not_allowed` `settings.invalid_value` | 通用设置只接受界面偏好白名单 |
| net / ldap | `net.dns.*` `net.tcp.*` `ldap.tls.*`（含 `ldap.tls.pin_mismatch`）`ldap.bind.*` `ldap.kerberos.*` `ldap.rootdse.failed` `ldap.config.*` `ldap.modify.insecure_password` `ldap.range.too_many_rounds` `ldap.range.incomplete` | 来自协议层，随 `stage` 给出失败阶段；`ldap.range.*` 是大属性范围检索的失败，没有 `stage`，表示已放弃操作、没有返回部分结果 |
| directory | `directory.invalid_filter`（带位置与原因，不发请求）`directory.access_denied` `directory.time_limit` `directory.read_failed` `directory.cursor_expired`（连接重建后旧分页游标失效，重新查询）`directory.too_many_cursors` `directory.not_sensitive` `directory.sensitive_filter`（MCP 来源按敏感属性过滤）`directory.query_name_taken` `directory.query_bad_name` `directory.query_filter_too_long` `directory.query_base_too_long` `directory.query_too_many_attrs` `directory.query_bad_attr`（保存查询的字段校验） | 目录读取与保存查询 |
| ssh / remote（#28，服务层；#29 起由 `RemoteOpsService` 绑定） | `ssh.handshake.failed` `ssh.hostkey.changed`（主机密钥与已记录的不一致、或服务器不再提供已固定类型的密钥，**阻断**，未发送凭据；须经「替换主机密钥」显式处置）`ssh.hostkey.rejected` `ssh.hostkey.unsupported` `ssh.hostkey.failed` `ssh.auth.failed` `ssh.key.invalid` `ssh.key.passphrase_required` `ssh.config.invalid` `ssh.session.failed` `ssh.exec.exit_missing` `ssh.connection.lost` `ssh.known_host.not_found` `ssh.known_host.changed`（确认期间已固定的记录被改动，需重新操作）`ssh.known_host.unchanged` `remote.invalid_target` `remote.credential_kind` | 阶段 `dns`/`tcp`/`handshake`/`hostkey`/`auth`；首次连接的主机密钥经原生确认框（SHA256 指纹）固定到 `ssh_known_hosts` |
| 明文绑定 | `ldap.bind.plaintext_refused` | 明文 LDAP 上默认不发口令/票据；Guard 与 ldapx 各拒绝一次 |
| remote（#27） | `remote.device_not_found` `remote.unsupported_protocol` `remote.invalid_request` `remote.failed` `remote.audit_incomplete` | 远程会话服务；Guard 拒绝沿用 `access.*` |
| remote 连接配置（#26 PR-A3） | `remote.not_configured`（设备尚未保存远程连接配置，连接前拒绝并审计）`remote.conn_invalid`（配置不合法）`remote.credential_required`（未指定凭据，且设备没有默认凭据） | 配置由 `DeviceConnService` 保存；配置缺失时远程连接一律拒绝 |
| remote 终端、命令、系统信息与进程/服务列表（#29、#31） | `remote.terminal_not_found`（会话不存在或已结束）`remote.terminal_exists`（会话 ID 重复）`remote.terminal_limit`（同时打开的终端达到 16）`remote.sysinfo_failed`（查询返回非零退出码）`remote.sysinfo_invalid`（输出无法解析）`remote.output_too_large`（远端输出超过 8 MiB，整体丢弃，不返回部分数据） | `RemoteOpsService` 的错误码。`remote.unsupported_protocol` 同样用于：SSH 设备的 PowerShell 执行、系统信息与进程/服务列表，WinRM 设备开终端。Guard 拒绝沿用 `access.*` |
| remote 写动作（#31 PR-2：结束进程、服务启停与启动类型） | `remote.target_busy`（同一设备上已有写操作在执行，立即失败；查询不受影响）`remote.state_unknown`（写脚本发出后连接中断或结果无法确认：远端可能已经执行，不要重复提交）`remote.process_changed`（确认前后 PID、名称或启动时间不符：进程可能已退出，或 PID 已被其它进程占用；没有结束任何进程）`remote.process_protected` `remote.process_access_denied` `remote.service_not_found` `remote.service_protected` `remote.service_dependents`（仍有运行中的依赖服务，不强制停止它们；预检阶段依赖服务名放在提示里，确认后才出现的依赖由写脚本在停止前拒绝，此时不停止也不启动任何服务）`remote.service_disabled` `remote.service_start_type_locked`（`Boot`、`System` 启动类型只读展示）`remote.service_access_denied` `remote.service_timeout`（30 秒内没有达到目标状态） | 写动作的错误码。受保护、依赖、禁用与名称不符的拒绝都发生在确认框之前：不弹框、不发写脚本，并写入拒绝审计 |
| 在线探测（#25） | `asset.probe_canceled`（探测被取消：不写记录、不推送结果）`asset.probe_failed`（探测过程出错）`invalid_argument`（探测间隔不在 300–86400 秒之间，或未选择设备）。拨号前的未授权拒绝不是错误：该设备的结果带 `access.out_of_scope`，`online` 为空，且不发出任何包 | `AssetService.Probe` / `SetProbeConfig` |
| 授权范围（#26） | `asset.scope_stale`（预览之后范围或授权状态变了：整笔不写，重新预览后再提交）`asset.still_out_of_scope`（显式授权后仍在范围外：域闸门未开，或被排除规则拦住；整笔回滚）`asset.observed_ip_refused`（探测回填的对象不是已授权的目录设备：手工设备与未授权设备的探测结果不写回台账，`SetObservedIP` 直接拒绝）。提交前的预检在 Guard 之前拒绝、不写审计；确认之后在事务内发现的（确认期间范围或授权状态变了），整笔回滚并写一条失败审计（`gr.Finish`） | 范围预览与授权写入（`AssetService.SetAuthorized`、`AccessService.AddScope` 等） |
| winrm（#27） | `winrm.dns.*` `winrm.tcp.*` `winrm.tls.*`（含 `winrm.tls.pin_mismatch`、`unknown_authority`、`hostname_mismatch`、`cert_expired`）`winrm.auth.rejected` `winrm.auth.failed` `winrm.kerberos.salt_unsupported` `winrm.shell.*` `winrm.exec_timeout` `winrm.exec.exit_missing`（命令已结束，但没有拿到可信的退出码，结果不可信）`winrm.session_closed`（会话已关闭，之后的请求直接拒绝、不再发起认证） `winrm.stdin_unsupported` `winrm.output_write_failed` `winrm.output_too_large` `winrm.cancelled` `winrm.cancel_unverified`（已要求终止但没能确认远端进程退出，按「可能仍在运行」处理） | 随 `stage`（dns/tcp/tls/auth/shell）给出；Kerberos 取票据失败沿用 `ldap.kerberos.*` |

## 3. 服务

### SystemService
| 方法 | 说明 |
|---|---|
| `Info()` → `SystemInfoDTO` | 版本、平台、是否开发模式、数据目录、操作者 |
| `Health()` → `HealthDTO` | 各组件状态（数据库、钥匙串…），`status: ok/degraded` |
| `OpenExternal(url)` | 仅 `http/https`（≤2048 字节、无控制/双向格式字符），经 Guard（`system.open_external`，高风险、Go 侧原生确认框展示完整地址、两段式审计）确认后用系统浏览器打开；其他协议或非法地址一律拒绝 |

### DomainService
| 方法 | 说明 |
|---|---|
| `List()` / `Get(id)` | 读取，**不含**任何口令；含 `lastTest*`、`namingContexts` |
| `Create(input)` / `Update(id, input)` | `Update` 是整体替换。安全降级（`readOnly` 关、`tlsSkipVerify` 开、`allowPlaintextBind` 开）每一项都是**高风险**，触发原生确认；取消则整个调用失败且不改库 |
| `Delete(id)` | 删除域；其审计保留 |
| `PinCertificate(id, host, mode)` | 固定某台服务器的证书公钥（SPKI SHA-256，#60）。**指纹不取自页面**：Go 侧重新握手取得，经原生确认框（主机、主题、颁发者、有效期、SPKI/证书 SHA-256 与 SHA-1、**带外核对指纹的提示**，中英双语）确认后写入；`mode=replace` 只保留新公钥（首次固定与「核对后替换」），`mode=add` 加为备用（每台至多 2 个）。高风险，动作 `domain.tls_pin`，审计两段并记录新旧指纹；取消则不生效。明文 LDAP 域返回 `domain.pin_needs_tls` |
| `UnpinCertificate(id, host, spkiSha256)` | 移除该主机的 pin（`spkiSha256` 为空 = 全部）。同样高风险、原生确认。`Update`/`SettingsService.Set` **都不能**写 pin；`Update` 保持 pin 不变，也不允许把带 pin 的服务器从列表里拿掉 |
| `Test(id, diag)` / `TestDraft(input, diag)` / `Discover(input, diag)` | 真实连接。`diag` 是 `Channel<StageDTO>`，按 dns→tcp→tls→kerberos→bind→rootdse 实时推送；返回 `TestResultDTO`。**连接失败是结果（`ok:false`+`error`），不是调用错误**；Guard 拒绝才是调用错误（明文绑定被拒例外：作为 bind 阶段失败返回，便于页面直接展示） |

`DomainDTO.tlsPins[]`：已固定的公钥（`host/spkiSha256/certSha256/subject/issuer/notBefore/notAfter/pinnedAt/reissuedAt?/expiry`，`expiry` 为 `ok|soon|expired`，30 天内到期为 `soon`）。`lastTestStatus=tls_error` 表示服务器出示的公钥与已固定的不一致；此时 `TestResultDTO.pinMismatch{host,pinned[],peer}` 给出并排对照，错误码 `ldap.tls.pin_mismatch`，**没有向服务器发送任何凭据**，诊断里也不提供「跳过校验」的出路。pin 跟主机走，636 / GC 3269 / StartTLS 共用；明文 389/3268 不适用。同一把密钥换发新证书时 pin 仍然匹配，Go 侧自动刷新记录的证书信息并写一条 `domain.tls_pin_refresh` 审计；`reissuedAt` 记录最近一次换发刷新的时间（界面据此显示「证书已换发，公钥未变」）。`TestDraft` / `Discover` 同样按主机使用已保存的 pin：编辑已固定的域时草稿测试不会退回 CA 链或跳过校验；改成没有 pin 的新主机则不继承 pin，开着跳过校验并带已保存凭据时走高风险确认。

事件 `domain:status`（`DomainDTO`）：测试结果落库后广播，列表据此刷新。

### DirectoryService
目录只读能力（#15 #16）。所有读取先过 `access.Guard`（`directory.read`；读敏感属性名为 `directory.read_sensitive`，会审计属性名），连接按域复用并自动重连。页面不传 actor。

| 方法 | 说明 |
|---|---|
| `Connect(domainId)` / `Connection(domainId)` / `Disconnect(domainId)` | 建立/查询/释放该域的目录连接；返回 `DirConnectionDTO`（状态、服务器、命名上下文、是否支持分页/排序） |
| `Children(domainId, dn, cursor, pageSize)` | 目录树懒加载：`dn` 的下一级子对象，`cursor` 非空时取下一页；返回 `DirPageDTO`（`entries/cursor/done/truncated/returned/elapsedMs`） |
| `Search(DirSearchDTO)` | 分页搜索（`baseDn/scope/filter/attributes/pageSize/maxResults/cursor`）；过滤器先在本地校验，语法错误返回 `directory.invalid_filter`（含位置）且**不发请求**；结果有上限与 `truncated` 标志 |
| `CloseCursor(cursor)` | 放弃未取完的分页 |
| `Entry(domainId, dn, attributes)` | 读一个条目：值按语法解码（SID/GUID/时间/UAC 位…），保留原始值；多值属性自动做范围检索 |
| `ValidateFilter(domainId, filter)` | 只做语法校验与「读作：…」白话说明，不连接目录 |
| `Schema(domainId)` | 属性架构（语法、单/多值、是否机密） |
| `RevealSecret(domainId, dn, attribute)` | 取一个敏感属性的**明文值**：高风险动作 `directory.read_secret`，原生确认 + 审计（只记 DN 与属性名，不记值）；MCP 来源一律拒绝。返回值页面不得缓存、不得进导出 |
| `ListQueries(domainId)` / `SaveQuery(dto)` / `DeleteQuery(id)` | 保存的查询（仅存定义、不存结果；项目隔离；保存前校验过滤器）；写入本机库，经 Guard 审计 |
| `ACL(domainId, dn)` | 读一个对象的安全描述符（#20）：所有者、主组、DACL（只请求 OWNER/GROUP/DACL，`LDAP_SERVER_SD_FLAGS`，不要求 SACL 权限）。SID 解析为名称（内建主体 + 域内对象，批量查询并缓存），ACE 里的扩展权限/属性集/属性/类 GUID 解析为名称，带继承标记与作用范围、SDDL。**敏感读取**：Guard 动作 `directory.read_acl`，审计只记 DN 与 ACE 数，不记描述符内容；目录不返回描述符（无读权限）时报 `directory.acl_denied`。返回 `ACLResult`；只读，MCP 暂不暴露 |
| `Trusts(domainId)` | 信任关系（#20）：`CN=System` 下的 `trustedDomain` 对象，解析方向/类型（含 AAD 信任，type 5）/属性位（含 `DISABLE_AUTH_TARGET_VALIDATION`），推出范围（林/林内/外部/Kerberos 领域/AAD）、传递性（外部信任不可传递）、SID 筛选状态 `sidFilter`（`on`/`off`/`n/a`：只有外部信任缺 `QUARANTINED_DOMAIN` 位才为 `off`；林信任在林边界默认筛选，`TREAT_AS_EXTERNAL` 时按外部规则）、选择性身份验证。`directory.read`；**不请求** `trustAuthIncoming/Outgoing` 等信任口令属性。返回 `TrustResult`（无信任时为空列表） |
| `GPOs(domainId)` | 组策略只读视图（#20）：`CN=Policies` 下的 GPO（版本拆成用户/计算机、启用状态、`gPCFileSysPath`、WMI 过滤器），以及域/OU/站点上的 `gPLink`/`gPOptions`（链接顺序、强制、禁用、阻止继承、指向不存在 GPO 的悬空链接；链接按「域 DN + GUID」匹配本域 GPO，指向其他域策略容器的标 `otherDomain`，不与本域同 GUID 的默认策略错配）。不读 SYSVOL 文件。`directory.read`；返回 `GPOResult`（Go 方法名 `GPOs`，生成的 TS 绑定为 `DirectoryService.gpOs`） |

**写操作（#17）**：以下方法都经 `access.Guard`（动作 `directory.add/modify/delete/move/rename`）并写两段式审计（判定 → 结果）；只读模式、写模式到期、域只读都在 Guard 处拒绝并留审计，**页面直接调 IPC 也绕不过**。写之前 Go 侧先读条目预检（工作区内同一连接，**不盲目重试**），高风险（任何删除、移动/改名容器、改 `userAccountControl`/`adminCount`/安全描述符/`sIDHistory`/委派属性、增删特权组成员（含经嵌套组间接隶属于特权组的组，#75）、敏感属性等）弹**系统原生确认框**（Summary + 风险项逐条列出，中英各一份）；确认被拒则不写。每个写请求可带 `expect:{whenChanged,uSNChanged}` 做乐观并发，不符返回 `directory.write_conflict`。口令类属性（`unicodePwd` 等）一律拒绝，改密走专门流程（#18）；写操作只在已加密连接上进行。审计只记属性名与脱敏后的值，敏感属性只记属性名。

| 方法 | 说明 |
|---|---|
| `ModifyEntry(DirModifyDTO)` | `changes:[{op:add|replace|delete, attr, values, base64}]`，返回 `WriteResultDTO{dn,risk,changed,whenChanged,uSNChanged}` |
| `AddEntry(DirAddDTO)` | `parentDn/rdn/objectClasses/attributes` 新建条目 |
| `DeleteEntry(DirDeleteDTO)` | `recursive=true` 用树删除控件（确认框列出子条目数）；非叶子且未 recursive → `directory.write_not_leaf` |
| `MoveEntry(DirMoveDTO)` / `RenameEntry(DirRenameDTO)` | 移动到新父容器 / 改 RDN |

敏感属性（ARCHITECTURE §8.3）在所有读取路径上都被替换为遮蔽标记（`masked:true`，值为「已屏蔽」），不进日志与审计。
事件 `domain:connection`（`DirConnectionDTO`）：连接状态变化（connecting/connected/degraded/…）时广播。

### LdifService（#19）
LDIF 导入导出。**页面拿不到本机路径**：文件由 Go 侧经系统原生对话框选取，页面只持有不透明句柄（最多 8 个，LRU 淘汰）；不存在「页面传路径」的方法。

| 方法 | 说明 |
|---|---|
| `PickFile()` | 原生「打开文件」对话框；返回 `LdifFileDTO{handle,name,size}`，取消时 `handle` 为空（不是错误） |
| `ReleaseFile(handle)` | 丢弃句柄（幂等） |
| `Preview(domainId, handle)` | 试运行：解析并对照目录当前状态逐条检查，返回 `LdifPlanDTO{digest,planDigest,counts,items,risks,secure,writable,highRiskLimit}`；**不写目录**，只读模式下也可用。语法错误按行号定位；记录里的 control 一律拒绝；`;range=` 之类带选项的属性名只允许出现在导出里 |
| `Import(domainId, handle, {planDigest,skipInvalid,continueOnError})` | 必须带预览返回的 `planDigest`；服务端重新分析并核对，文件或目录状态变了就拒绝（`directory.write_conflict`）；预览里已存在的目标还核对其 `objectGUID` 与 `uSNChanged`（一并计入 planDigest）。执行时每条修改、删除、改名/移动都带上这组期望：预览之后同 DN 的对象被改动（`uSNChanged` 变化）或被删除重建（`objectGUID` 变化）时只中止该条（`directory.write_conflict`，未设 `continueOnError` 则随即停止）并如实报告，不会误改新对象；预览时不存在的目标（`add`）不带期望。写模式 + 加密连接才行；整个批次一次 Guard 判定（高风险，Go 侧原生确认框，列出记录数与各类操作计数、聚合风险项、**每一条高风险记录的操作/DN/原因**，以及目标 DN（高风险排在前面，被省略的只会是低风险记录）和文件摘要；高风险记录超过单批上限 `highRiskLimit`（30）时拒绝并要求拆分文件，审计 Detail 带完整高风险记录清单），随后逐条经现有写服务执行、各自两段式审计；确认只覆盖预览里列出的高风险记录，执行时写服务判为高风险而预览不是（目录在确认后变化）则中止整批。**口令类属性（#87）**：`unicodePwd`、`userPassword`、`clearTextPassword`、LAPS 等口令类属性允许经导入写入，但含这类属性的记录一律判为高风险（原因只含属性名），**不并入**整批那一次确认，而是追加两级原生确认（凡写口令类属性一律两级，单账号同款；`Guard` 的 `Reconfirm`：第一级整批与对象、属性名，第二级再确认「不可撤销」，两级都同意才写；`ConfirmRequest.Stage/Stages` 标明级数；审计判定记 `confirm_levels=2`，Detail 的 `restricted_records` 只含 DN 与属性名），确认框不含值；账号**原本**带 `PASSWD_NOTREQD` 时导入不隐式改 `userAccountControl`，但确认框逐个列出这些账号并提示「该账号允许空口令，重置后仍保留此标志」（审计同记）；清除 `userPassword` 同样按口令属性处理；复用 #18 的约束：只在 LDAPS/StartTLS 上写（预览即判无效，Guard 与 ldapx 再各拒绝一次）、`unicodePwd` 的值须是 UTF-16LE 的 `"口令"`（非空、≤256 字符、无 NUL）且只能写在用户/计算机账号上、同一条记录不能同时设 `PASSWD_NOTREQD`，目录的口令策略拒绝沿用 `directory.password_policy` 等可读错误；只读模式、写模式到期、域只读照常拒绝。`supplementalCredentials`、`dBCSPwd`、`ntPwdHistory`/`lmPwdHistory`、`pek*`、`msDS-ManagedPassword`、信任口令、`msDS-KeyCredentialLink`、`msTPM-OwnerInformation`、`msFVE-KeyPackage` 等目录派生/保管的材料（属性名先 AttrBase 规范化）不能直接写，预览即判无效（`directory.password_derived_attribute`）；`msLAPS-Encrypted*`（#93）同样默认拒绝，错误码 `directory.laps_encrypted_attribute`，明文的 `msLAPS-Password`/`ms-Mcs-AdmPwd` 仍按口令类属性处理。口令值不进预览、确认框、审计 Detail、日志与错误；通用属性编辑（`DirectoryService.ModifyEntry` 等）仍一律拒绝口令类属性。默认遇到第一个错误即停止；`LdifResultDTO` 写明成功/失败/跳过/未执行。进度走事件 `ldif:progress` |
| `CancelImport()` | 取消正在进行的导入（已执行的不回滚，未执行的计入 `notExecuted`） |
| `Export({domainId,baseDn,scope,filter,attributes,maxResults})` | （`maxResults` 由服务层统一裁剪：≤0 取默认，超过硬上限取硬上限） 先弹原生「保存」对话框（取消则不搜索、不写文件），再分页搜索并写成 LDIF（临时文件 + 原子改名，权限 0600）。敏感属性（ARCHITECTURE §8.3）与口令类属性**一律不导出**，没有「包含敏感属性」的选项；被排除的属性名**不写进文件**（文件头注释只说明「已排除」），只在返回值、界面与审计里给出。大属性（如超过单次返回上限的大组成员）按 `;range=` 分段**续取到完整**，不设值数上限；续取超过轮数上限，或服务器中途停止分段时，整次导出中止，返回 `ldap.range.too_many_rounds` / `ldap.range.incomplete`，不留文件、不返回部分结果；导出途中条目被删除同样中止（`directory.read_failed`，提示重新导出）。动作 `directory.export`，审计范围/条数/被排除的属性名。MCP 不可用 |

事件 `ldif:progress`（`LdifProgressDTO{done,total,failed,skipped}`）。

### AssetService（#24）
资产台账：**LDAP 计算机对象**与**在线设备（探测）**是两个独立维度，`AssetDTO` 里分别是 `directory`（`state=present|deleted`、`enabled`、`whenChanged`、`syncedAt`…）与 `probe`（`online`、`probedAt`、`address`、`services[{name,port,state,detail,elapsedMs}]`、`error`；从未探测为 `null`，`online` 为 `null` 表示未能判断。`services.name` 为 `winrm_http|winrm_https|ssh`，`state` 为 `available|auth_required|unidentified|closed|filtered|untrusted_cert`；`untrusted_cert` 表示 WinRM HTTPS 监听中但证书不受信，未发送任何请求）。每个字段在 `fieldSources` 里带来源（`ldap`/`manual`/`probe`）与最近变更时间。`authorization` 是授权管理状态（#26，默认 `unauthorized`）：只能经 `SetAuthorized`（本服务）或范围规则（`AccessService`）授予；台账字段变化（IP 改入排除网段、身份变化）只会把它收回为未授权。所有数据都按默认项目读写，表均带 `project_id`。目录来源的字符串一律按纯文本渲染。

| 方法 | 说明 |
|---|---|
| `List({filter,sort,desc,offset,limit})` | 搜索（主机名/FQDN/IP/OS/OU/备注/标签）、筛选（域、OU、OS、标签、仅收藏、来源、目录状态 `present\|deleted`、在线 `online\|offline\|unknown`、授权状态、分组 `group: {by,key}`，见 `Groups`）、排序（白名单键，未知键回退主机名）、分页（默认 100，最大 1000）。`asset.read` |
| `Groups(by, filter)` | 分组视图，`by` 为 `domain\|ou\|os\|tag`；`key` 为空表示「未设置」。`filter.group` 为 `{by,key}` 时只统计该分组内的设备（`null` 表示未选分组）；成员关系与 `List` 的分组筛选同源、精确匹配（OU 不含子树） |
| `Get(id)` | 单台设备 |
| `Create(input)` / `Update(id, input)` / `Delete(id)` | 手工录入/编辑/删除非域设备。目录同步的设备只能改 `ip`（其余字段来自目录，传不同值返回 `asset.ldap_owned_field`），不能删除（`asset.not_manual`）——对象从目录消失时只标记为「目录中已删除」，台账保留 |
| `SetTags(id, tags)` / `SetNote(id, note)` / `SetFavorite(id, favorite)` | 标签（≤20 个、每个 ≤32 字符、不含逗号与控制字符）、备注（≤2000 字符）、收藏。同步永不覆盖这些字段 |
| `Sync(domainId, {full})` | 从目录同步计算机对象：首次或 `full` 全量；之后增量：按 `uSNChanged ≥ 水位` 过滤，水位是搜索**之前**读到的 rootDSE `highestCommittedUSN`（分页期间被修改的对象下次一定会再读到）。域控身份用 `invocationId`（rootDSE `dsServiceName` → nTDSDSA 对象），不是配置里的主机名；身份变了（换域控、DNS 轮询/负载均衡落到别的 DC、DC 从备份还原）或读不到身份，本次自动改做全量并重置水位，结果带 warning。`uSNChanged` 是每台 DC 各自的序号，所以永远不跨 DC 沿用水位。**整轮必须落在同一条连接上**：收尾时再读一次同步点，连接代次或身份与开头不一致（中途断线重连到另一台 DC）就放弃本轮、什么都不写（`asset.sync_dc_changed`），下一轮重来；读不到 `invocationId` 时退回 `ds:` + dsServiceName，只能检测换 DC，检测不到备份还原。每次另做一次仅取 `objectGUID` 的枚举，用来发现被删除/还原的对象（按 GUID 识别，OU 移动不会产生重复）；结果被截断时不推进水位、不标记消失。同名的手工设备会被认领。域被删除后重新添加，按 GUID 认领孤儿资产之前先核对**域 SID**（不一致或无法核对不认领，结果带 warning），认领时授权状态重置为未授权。同一域同时只允许一个同步（`asset.sync_running`）。进度走事件 `asset:sync` |
| `SyncStatus(domainId)` | 最近一次同步的时间、模式与结果 |
| `PickImportFile()` / `ReleaseImportFile(handle)` | 原生「打开文件」对话框选 CSV；页面只持有不透明句柄（最多 4 个），拿不到路径；文件 ≤5 MiB |
| `ImportPreview(handle)` | 试运行：逐行给出 `create\|update\|unchanged\|error`，**所有错误行**带行号、字段与错误码，返回文件 SHA-256 `digest`；不写库。支持 UTF-8 BOM、`,` `;` Tab 分隔、中英文表头别名；以 `'` 开头且去掉前导 `'` 后像公式的单元格会被还原一个 `'`（导出时原值本身以 `'` 开头且像公式的也多加一个，往返不丢信息） |
| `Import(handle, {expectDigest,skipInvalid})` | 必须带预览的 `digest`（文件被换过则拒绝 `asset.import_digest_mismatch`）；有错误行时默认整批拒绝（`asset.import_has_errors`），`skipInvalid` 跳过错误行。已有的目录对象只补 IP/备注/标签（不覆盖目录字段）；手工设备更新其手工字段，标签取并集。先过 Guard（判定记录）再读文件内容与台账；失败（digest 不一致、有错误行等）也写结果记录。**digest 只证明提交的文件字节与预览时相同**，不保证预览之后台账没变——提交时按当前台账重新计算每行动作并在一个事务里写入。手工设备的主机名在项目内唯一（不分域），CSV 文件内按「主机名 + 域」判重、对已有设备按主机名（给了域则再按域）匹配；因此同一份文件里两行同主机名不同域且都要新建手工设备时，第二行报 `asset.hostname_taken` |
| `AuthorizePreview(id, authorized)` / `AuthorizeBatchPreview(ids, authorized)` | 单台或批量授权预览：`ScopePlanDTO`（受影响的设备、`digest`）。只读，不写 |
| `SetAuthorized(id, authorized, expectDigest)` / `SetAuthorizedBatch(ids, authorized, expectDigest)` | 显式授权/取消授权单台或多台设备；`expectDigest` 必须取自对应的预览，否则 `asset.scope_stale`。授权是放宽：`asset.authorize`，受只读约束、两级原生确认，任一目标设备域闸门未开或被排除则 `asset.still_out_of_scope` 整笔拒绝；取消是收紧：`asset.deauthorize`，不受只读约束、不弹框、两段审计 |
| `Probe(ids)` | 手动在线探测（#25）：只探测授权清单内的设备，未授权设备在 Guard 处拒绝、不发出任何包；每台返回 `AssetProbeDTO`（`online`、`services`、`address`、`probedAt`、`error`），同时推送事件 `asset:probed`。`asset.probe`（拒绝与结果都写审计）。并发 8，TCP 连接超时 3 秒，服务识别超时 4 秒 |
| `ProbeConfig()` / `SetProbeConfig({enabled,intervalSec})` | 定时探测开关与间隔（默认开启、1800 秒，可配 300–86400 秒，关闭时零流量）。读取走 `asset.read`；写入走 `asset.probe_config`（豁免全局只读，写审计）。设置 `ProbeConfig` 与 `Probe` 是两条不同的路径，不经 `SettingsService.Set` |
| `Scope(id)` | 单台设备的范围判定（命中的规则与原因），只读 |
| `Export({format,filter})` | 先弹原生「保存」对话框，再写 CSV（UTF-8 BOM）或 JSON（临时文件 + 原子改名）。按主机名、ID 的 keyset 分页读库（不用 OFFSET，导出期间有增删也不重复、不漏已存在的行），顺序固定。CSV 中跳过前导空白后以 `= + - @`（含全角 `＝＋－＠`）开头、或以 TAB/CR/LF 开头的单元格前加 `'` 以防公式注入；目录对象列（`dir_*`）与在线探测列（`probe_*`）分列成组 |

事件 `asset:sync`（`AssetProgressDTO{domainId,phase,done,total}`，`phase` 为 `enumerate|fetch|apply|done`，只含计数）。事件 `asset:probed`（`AssetProbeDTO`，每台被探测的设备一条；被取消的探测不推送。定时探测只扫描授权设备，未授权设备不产生事件；手动探测对未授权设备推送带拒绝码的结果）。

Guard 动作：`asset.read`（只读）、`asset.write`、`asset.probe`（手动探测：只读下放行，拒绝与结果都写审计）、`asset.probe_scheduled`（定时探测：只读下放行，拒绝写审计，允许的结果不逐条审计）、`asset.probe_config`（探测开关与间隔：豁免全局只读，写审计）、`asset.authorize`（放宽授权：两级原生确认，只读下拒绝）、`asset.deauthorize`（收紧授权：不弹框，只读下放行）、`asset.sync`、`asset.import`（本地台账写入，豁免全局只读开关，与保存的查询一致，仍需 RBAC 并写两段式审计）、`asset.export`（审计）。审计 `detail` 只含计数与标识，不含备注原文。

### ObjectService

类型化对象管理（#18）：用户、计算机、组、OU 四类页面共用。**不另起写入路径**：所有写方法都在 `directory.Service` 内委托给 #17 的写流水线（Guard 权限 + 只读/写模式限时 + 高风险原生确认 + 两段式审计 + 乐观并发），只额外做「按类型校验目标」「限定可编辑属性」「把启用/解锁/加组翻译成属性变更」。`kind` 取 `user|computer|group|ou`，目标不是声明的类型 → `directory.kind_mismatch`。

| 方法 | 说明 |
|---|---|
| `List(ObjectListDTO)` | 按类型分页列出：`kind/baseDn/oneLevel/query`（名称/账号名/显示名/邮箱/描述子串，已转义）、`status`（`enabled|disabled|locked`）、`os`、`scope`、`security`、`memberOf`（直接成员）与 `nested`（含嵌套，`LDAP_MATCHING_RULE_IN_CHAIN`）；`pageSize/max/cursor` 同 `DirectoryService.Search`。返回 `ObjectPageDTO`；计算机行是**目录里的计算机账户记录**，不代表该主机在线（`lastLogonTimestamp` 约每 14 天才同步一次） |
| `Get(domainId, dn, kind)` | 详情：对象字段 + `memberOf`、成员（上限 5000，超出标 `membersTruncated`）、OU 子项数。敏感属性仍遮蔽 |
| `Update(ObjectUpdateDTO)` | 按类型白名单修改常用属性（`set:{属性:值}`，空串=清除），无变化不发请求 |
| `SetEnabled(EnabledDTO)` / `Unlock(domainId, dn, expect)` | 启用/禁用（改 `userAccountControl`，属高风险属性，原生确认）；解锁（`lockoutTime=0`） |
| `ResetPassword(PasswordResetDTO)` | 管理员重置口令（`unicodePwd` Replace，可选下次登录须改/同时解锁）。动作 `directory.reset_password`，**一律高风险**，并按「凡写口令类属性一律两级」经 `Guard` 的 `Reconfirm` 弹**两级**原生确认（第一级 1/2 是重置本身，第二级 2/2 强调不可撤销并再列对象与属性名；任一级取消零写入；两级之间写模式到期或切回只读则拒绝写入；审计判定记 `confirm_levels=2`；中英文案由后端生成，不含口令）；**只在 LDAPS/StartTLS 上发送**，连接未加密时 Guard 与 ldapx 各拒绝一次（`directory.password_insecure_channel`），不会发出口令；口令不进审计/日志 |
| `ChangePassword(PasswordChangeDTO)` | 用户自改口令（同一请求里 Delete 旧口令 + Add 新口令）。动作 `directory.change_password`；同样两级原生确认，只走加密连接 |
| `AddMembers/RemoveMembers(MembersDTO)` | 组成员增删（一次 ≤500）；特权组变更自动判定为高风险；目标组直接或经嵌套组隶属于特权/受保护组（`adminCount=1`）同样判为高风险（#75），传递成员查询失败、超时或结果不完整也按高风险处理（fail-closed）。重复/不存在 → `directory.member_exists/member_missing` |
| `Move/Rename/Delete` | 类型化移动（一律高风险：会改变适用的组策略与委派）/ 改名 / 删除（一律高风险；系统对象 `directory.object_protected`；非空 OU 需 `recursive`） |
| `CreateUser/CreateGroup/CreateOU/CreateComputer` | 新建。用户可带初始口令与启用：不带口令则一次低风险 Add（保持禁用）；带口令则**新建、`unicodePwd`、最终 `userAccountControl`（512/514）在同一次 Add 里写入**，一次 Guard 判定、两级原生确认（第二级文案写明「初始口令」），两级都通过并写前重判 Guard 之后才发出——任一级取消或两级之间模式变化都零写入、不会留下账号 |

新增错误码：`directory.kind_mismatch` `directory.member_exists` `directory.member_missing` `directory.object_protected` `directory.password_insecure_channel`（Guard 拒绝）`directory.password_policy`（长度/复杂度/历史/最短使用期限）`directory.password_invalid` `directory.password_wrong_old` `directory.password_not_account` `directory.password_required`（启用没有口令且带 PASSWD_NOTREQD 的用户时拒绝，须先重置口令）。

### AccessService
| 方法 | 说明 |
|---|---|
| `State()` | `{readOnly, writeUntil?, distinctApprover, startReadOnly, defaultMinutes, maxMinutes}` |
| `EnableWriteMode(minutes)` | 开启**限时**写模式（0 = 默认 45 分钟，上限 8 小时）；高风险，原生确认；到期自动回只读（后端按时间判定，不依赖页面） |
| `SetReadOnly()` | 立即回到只读（低风险） |
| `SetStartReadOnly(on)` | 「启动时恢复只读」（默认开）：应用重启后即使上次写模式未到期也回到只读；关闭它是高风险（原生确认） |
| `SetDistinctApprover(on)` | 「审批人须不同于发起人」。开启时单人模式的高风险操作会被 `access.approver_required` 拒绝；关闭它本身是高风险、允许本人确认 |
| `ListScopes()` | 项目范围规则：已打开的域列表、各域已同步与范围内台数统计（`domains`）、全部非资产规则及当前命中设备数（`rules[].matchedCount`），以及按资产显式授权/排除清单（`explicitAssets`）（只读） |
| `PreviewScope(ScopeChangeDTO)` | 预览一次范围变更（新增或删除规则、开关域闸门）：返回受影响设备、`digest`、风险项、将断开的会话数（`sessions`）与撤销后是否需补显式排除（`willDeny`），不写 |
| `AddScope(ScopeChangeDTO, expectDigest)` / `RemoveScope(ruleId, expectDigest)` / `SetDomainScope(domainId, open, expectDigest)` | 范围变更。放宽（新增允许规则、删除排除规则、打开域闸门）走 `asset.authorize`；收紧（新增排除规则、删除允许规则、关闭域闸门）走 `asset.deauthorize`。两段式审计 |

默认**只读**（失败即关闭）。事件 `access:changed`（`AccessStateDTO`）：状态变化或写模式到期时广播。

### CredentialService
`List()` / `Create(dto)` / `Update(id, dto)`（口令字段为 `null` 表示不改）/ `Delete(id)`。被域或设备连接配置引用的凭据不能删除（`credential.in_use`）。钥匙串不可用时 `Create/Update` 返回 `credential.keystore_unavailable`。

### AuditService
| 方法 | 说明 |
|---|---|
| `List(filter, offset, limit)` | `AuditPageDTO{records,total}`；`filter` 可按 `actor/action/domainId/requestId/result/phase/since/until` |
| `Verify()` | 校验哈希链；失败给出 `brokenSeq` 与原因 |

事件 `audit:appended`（`AuditRecordDTO`）：每条审计写入后广播。

### SettingsService
`Get(key)` / `List()` / `Set(key, jsonText)`：值是 **JSON 文本**。键白名单只含界面偏好：`ui.theme`、`ui.language`、`ui.table_density`、`ui.session_timeout`、`operator.name`。
**安全相关开关（读写模式、审批人约束、风险阈值）不在这里**，只能走 `AccessService` 的专用方法。

### RemoteService（#27）
远程会话的**只读状态与断开**。连接、终端与命令执行不在这里，见下方 `RemoteOpsService`（#29）。
| 方法 | 说明 |
|---|---|
| `Sessions()` → `RemoteStatusDTO[]` | 当前会话（设备 × 凭据）及状态 |
| `Disconnect(assetId, credentialId)` → 断开数 | 入参是资产 ID（与 `AssetDTO.id` 相同，不接受主机名或地址）；`credentialId` 为空则断开该资产全部会话。断开是收紧动作，不需要确认 |

`RemoteStatusDTO{assetId,credentialId,protocol,state,reason?,code?,generation,at}`，`state` ∈ `idle|connecting|connected|degraded|disconnected|auth_failed|unreachable|tls_error`。事件 `remote:status`（`RemoteStatusDTO`）：状态变化时广播。连接前由 `access.Guard` 做范围检查（拨号地址只来自 `AuthorizeDial`；范围外返回 `access.out_of_scope` 且不拨号），并写两段式审计。

### DeviceConnService（#26 PR-A3）
资产的远程连接配置：协议、端口、WinRM 的 HTTP/HTTPS 与认证方式、额外信任的 CA、跳过证书校验、默认凭据。配置里**没有主机地址、realm 或 KDC**：拨号地址只来自资产台账并经 `Guard.AuthorizeDial`，realm 与 KDC 由凭据与域决定（ARCHITECTURE.md §10.2）。证书钉扎不在这里，按主机存于域（§6.1）。
| 方法 | 说明 |
|---|---|
| `Get(assetId)` → `DeviceConnDTO` | 只读，不写审计。未配置返回 `configured:false`，不是错误 |
| `Save(dto)` → `DeviceConnDTO` | 整行覆盖，经 `Guard` 写审计，不改授权列。跳过证书校验（`skipVerify`）需要高风险原生确认，由 Go 侧 `access.Confirmer` 弹出，页面不回传确认凭证；审计只记 CA 的 SHA-256，不记 PEM。只读模式返回 `access.read_only` |
| `Delete(assetId)` | 删除配置并断开该资产上的远程会话，经 `Guard` 写审计。只读模式返回 `access.read_only` |

`DeviceConnDTO{assetId,configured,protocol,port,https,winrmAuth,skipVerify,caPem,defaultCredentialId,updatedAt}`。`protocol` ∈ `ssh|winrm`；`port` 为 0 时取协议默认端口（ssh 22，WinRM HTTP 5985，HTTPS 5986）；`winrmAuth` ∈ `ntlm|kerberos|basic`，`basic` 只能用于 HTTPS。ssh 配置不得设置 HTTPS、认证方式、跳过校验或 CA。`defaultCredentialId` 必须存在于默认项目。

### RemoteOpsService（#29、#31）
交互终端、命令执行、系统信息与进程/服务只读列表。页面只传资产 ID、凭据 ID 与会话 ID：会话 ID 由页面生成（32 位十六进制），服务端只检查非空与长度上限（64）。拨号地址仍只来自资产记录并经 `Guard.AuthorizeDial`，与 `RemoteService` 相同。高风险确认由 Go 侧 `access.Confirmer` 弹出，方法没有确认参数。

| 方法 | 说明 |
|---|---|
| `OpenTerminal(TerminalOpenDTO, Channel<TerminalChunkDTO>)` → `TerminalDoneDTO` | 仅 SSH 设备（OpenSSH PTY）；WinRM 设备返回 `remote.unsupported_protocol`（WinRS 没有 PTY）。每次打开都经高风险确认（动作 `remote.shell`）。**阻塞到终端结束**，输出经通道实时推送；`exitCode` 为远端 shell 退出码，非零不是错误。页面关闭或调用方取消（如关标签）按正常结束处理：返回 nil 错误，`exitCode` 不作保证。会话 ID 重复返回 `remote.terminal_exists`，同时打开的终端达到 16 个返回 `remote.terminal_limit` |
| `TerminalWrite(sessionID, data)` | `data` 是原始文本（不是 base64）。输入不进审计也不写日志，审计只记打开与结束。未知或已结束的会话返回 `remote.terminal_not_found` |
| `TerminalResize(sessionID, cols, rows)` | 页面尺寸变化时调用。错误码同上 |
| `TerminalClose(sessionID)` | 结束终端并释放远端会话。页面关标签或卸载时调用。错误码同上 |
| `Exec(ExecDTO, Channel<ExecChunkDTO>)` → `ExecResultDTO` | 每条命令都经高风险确认（动作 `remote.exec`）。SSH 设备：`powerShell` 为真返回 `remote.unsupported_protocol`；审计只记命令的 SHA-256、长度、程序名与退出码。WinRM 设备：经 WinRS 执行，PowerShell 模式以 `-EncodedCommand` 传入脚本，完整命令行（`powershell.exe …` 前缀加 base64 编码后的脚本）超过 8000 字符直接报错，不分段。两种设备的审计都不记命令原文（参数里可能有口令）。stdout 与 stderr 分通道实时推送；非零退出码不是错误 |
| `SystemInfo(assetID, credentialID)` → `DeviceSystemInfoDTO` | WinRM 设备的固定只读 PowerShell 查询，输出 JSON。低风险（动作 `remote.query`），每次都写审计。SSH 设备返回 `remote.unsupported_protocol`；查询返回非零退出码时为 `remote.sysinfo_failed`，输出无法解析时为 `remote.sysinfo_invalid` |
| `Processes(assetID, credentialID)` → `ProcessListDTO` | WinRM 设备的固定只读 PowerShell 查询（`Win32_Process`），低风险（动作 `remote.query`），每次都写审计。返回 `{collectedAt, items}`，每项含 `pid`、`name`、`user`、`cpuSeconds`（累计秒数）、`workingSetBytes`、`startedAt`（ISO 8601 UTC）、`commandLine`、`commandLineAvailable`、`protected`。`user`、`startedAt`、`commandLine` 取不到（权限不足、进程已退出）时为 null，不是错误。命令行经服务端脱敏并截断到 2048 个字符，原文不返回。`protected` 为真时界面禁止结束（PID 0、4 与 T8 列出的系统进程）；服务端 `KillProcess` 对同一清单同样拒绝（`remote.process_protected`，确认框之前）。整体上限 8 MiB，超限返回 `remote.output_too_large`，不返回部分列表。SSH 设备返回 `remote.unsupported_protocol` |
| `Services(assetID, credentialID)` → `ServiceListDTO` | WinRM 设备的固定只读 PowerShell 查询（`Win32_Service`），低风险（动作 `remote.query`），每次都写审计。每项含 `name`、`displayName`（中文原样返回）、`state`、`startType`（`automatic`、`manual`、`disabled`；`Boot`、`System` 等原样只读展示）、`delayedAutoStart`、`runAs`（查不到为 null）、`protected`。不返回服务的可执行文件路径（`PathName`）。上限与错误码同 `Processes`。SSH 设备返回 `remote.unsupported_protocol` |
| `KillProcess(KillProcessDTO)` → `ActionResultDTO` | WinRM 设备结束一个进程（动作 `remote.process_kill`，高风险，每次经系统原生确认框）。入参 `pid`、`name`、`startedAt` 必须与 `Processes` 返回的同一进程一致：确认框之前核对一次，确认之后写脚本内（`Terminate` 之前）再核对一次，不符返回 `remote.process_changed`，不结束 PID 被复用的进程。核对与 `Terminate` 之间仍有极短的时间窗口，协议层无法完全消除。受保护进程（与 `Processes` 的 `protected` 同一清单）返回 `remote.process_protected`；权限不足返回 `remote.process_access_denied`。审计 detail 不含命令行。SSH 设备返回 `remote.unsupported_protocol` |
| `ControlService(ControlServiceDTO)` → `ActionResultDTO` | WinRM 设备启动、停止或重启服务（动作 `remote.service_control`，高风险，三种操作都经确认框，包括启动）。不使用强制参数：有运行中的依赖服务时，停止与重启返回 `remote.service_dependents`（预检阶段依赖服务名放在提示里）。确认后才出现的运行中依赖由写脚本在停止前发现，同样返回该错误码，且不停止、不启动任何服务；停止使用 `Win32_Service.StopService`，不级联停止依赖服务。受保护服务（`WinRM`、`sshd`、`Winmgmt`、`RpcSs`、`RpcEptMapper`、`DcomLaunch`、`LSM`、`SamSs`、`EventLog`、`Netlogon`、`NTDS`、`KDC`）拒绝停止与重启，启动不拦。禁用服务的启动与重启返回 `remote.service_disabled`。状态迁移超过 30 秒返回 `remote.service_timeout`。SSH 设备返回 `remote.unsupported_protocol` |
| `SetServiceStartType(SetServiceStartTypeDTO)` → `ActionResultDTO` | WinRM 设备修改启动类型（`automatic`、`manual`、`disabled`；动作 `remote.service_start_type`，高风险，经确认框）。只改启动类型，不改延迟自动启动标记。受保护服务返回 `remote.service_protected`；`Boot`、`System` 启动类型由系统管理，返回 `remote.service_start_type_locked`。SSH 设备返回 `remote.unsupported_protocol` |

- 写动作返回 `ActionResultDTO{result, auditIncomplete}`。动作已经执行、但结果没能写进审计时，返回 `result: "ok"` 与 `auditIncomplete: true`，不返回错误：页面应提示「操作已执行，但审计记录不完整」，并且不要重复执行。
- 终端与命令输出一律是 base64 编码的原始字节：JSON 字符串装不下任意字节，UTF-8 字符也可能被切在两段之间，页面用流式解码器拼接。
- 会话与命令历史只在页面内存里，不建 `remote_sessions`、`command_history` 表：页面卸载或进程退出即丢失。

## 4. 审计的两阶段

每次受 Guard 管控的操作写两条记录，共享 `requestId`：

1. `phase=decision`：Guard 的决定，`result` 为 `allowed` 或 `denied`；
2. `phase=outcome`：操作完成后的结果，`result` 为 `ok` / `error` / `cancelled`，`detail` 含错误码与 `duration_ms`。

写操作的动作结果由服务层经 `Grant.Finish` 写入：操作本身成功但 `outcome` 记录写入失败时，调用返回错误（「已生效，但结果记录写入审计失败」），不静默吞掉；连接测试（`Test*`/`Discover`）的结果仍然返回，审计写入失败只记日志。

高风险动作的放开项各有独立的动作名，审计里可区分：`access.enable_read_only` / `access.disable_read_only`、`access.enable_distinct_approver` / `access.disable_distinct_approver`（风险等级由动作注册表决定，不由调用方传入）。`Test*`/`Discover` 在「跳过证书校验 + 已保存凭据」或明文绑定时按高风险走原生确认。

只有 `allowed` 决定而没有 `outcome`（进程在中途退出）时，页面显示「结果未知」。页面按 `requestId` 合并两条。

## 5. Channel 约定

- 流式输出用 `Channel<T>`；Go 侧 `Send` 返回 `ErrChannelClosed` 时（页面已离开）应停止并返回。
- Channel 参数永远是最后一个参数；`ctx` 在页面窗口销毁或调用取消时取消。
- Channel 载荷也是 DTO，同样不含机密，错误详情已脱敏。

## 6. 事件

| 名称 | 载荷 | 何时 |
|---|---|---|
| `domain:status` | `DomainDTO` | 域连接测试结果落库后 |
| `domain:connection` | `DirConnectionDTO` | 目录连接状态变化 |
| `access:changed` | `AccessStateDTO` | 读写状态变化或写模式到期 |
| `audit:appended` | `AuditRecordDTO` | 新增审计记录 |
| `asset:sync` | `AssetProgressDTO` | 资产目录同步进度 |
| `asset:probed` | `AssetProbeDTO` | 在线探测结果（每台被探测的设备一条；定时探测只含授权设备） |
| `remote:status` | `RemoteStatusDTO` | 远程会话状态变化（连接中/已连接/重连/断开/认证失败…） |

## 7. 新增接口的检查清单

1. 服务层实现 + 单测；写操作走 Guard 并有审计测试。
2. ipc 层 DTO（`json` 标签）、`AttachX` 装配、错误经 `Mapper.Err`。
3. 更新 `surface_test.go` 与本文；`bun run generate` 并提交 `mygo.ts`。
4. 前端文案进 `frontend/src/i18n/{zh-CN,en}.ts`（两份必须同键，有测试）。
