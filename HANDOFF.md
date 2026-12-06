# HANDOFF：在飞状态快照

> 快照时间：2026-12-06。本文只记录「此刻」的状态；合并后清理已完成项。历史以 issue、PR 与 git 记录为准。

## 当前阶段

Phase 1 已全部合并到 `master`（PR #53、#54、#56、#57；#2–#11、#13 已关闭）。应用可以启动，能真实连接域控完成 RootDSE 识别与分阶段诊断，Domains / Credentials / Audit Logs / Settings 四个页面可用。Phase 2 进行中：#15（目录读取基础）与叠在其上的 #16（LDAP Explorer）见下表。

## 在飞分支与 PR

| 分支 | PR | 内容 | 状态 |
|---|---|---|---|
| `claude/fix-121-winrm-exitcode` | 草稿 PR（Closes #121） | winrm 退出码：Done 状态缺少 stdout/stderr 结束标记，或 ExitCode 缺失/不是整数时返回 `winrm.exec.exit_missing`，不再当作 0（实测根因：首个 Receive 晚于命令退出，服务端返回 Done/0 且无输出流；不重试）；winhost 增加非零退出码多次核对 | 草稿；winhost 基础用例已按协调者决定改为带输出或 ping 的严格断言，并增加立即退出探针（只接受 7 或 exit_missing）；最终 head 的 CI 全绿后待交叉评审；合并后删除本行 |
| `claude/phase2-directory-read` | #15 的 PR | `ldapx` 分页/范围检索/Filter 解析，`adattr` 属性解码，`internal/session` 连接池与状态机，`service/directory`（Guard 读检查、敏感属性屏蔽、`ReadSecret`、游标与截断），域服务 `Open`/`OnChange` | 草稿；评审修订已处理（证书固定接入连接池、敏感属性带选项/OID 写法、游标服务器端放弃、锁屏回收）；CI 通过后复审 |
| `claude/phase2-ldap-explorer` | #16 的 PR（base = `claude/phase2-directory-read`） | `DirectoryService` IPC（Children/Search/Entry/ValidateFilter/RevealSecret/保存查询…）、`saved_queries` 迁移与 `service/directory.Queries`、LDAP 浏览器页面（懒加载目录树、分页结果、属性面板、保存查询、CSV/LDIF 导出） | 草稿；#15 合并后需改 base 为 `master` |
| `claude/arch-design-followups` | #61（Closes #59） | 文档：证书固定设计、审批人约束默认值、`design/` 目录、负责人已定事项；并按已合并的 Phase 1 实现核对三份文档 | 草稿，已交叉评审（无阻塞项），已 rebase 到 Phase 1 合并后的 `master`；新 head 需重新评审后由协调者安排合并 |
| `claude/pin-hardening` | #67（Closes #67） | 证书固定加固：主机名规范化匹配 pin、`Test`/`TestDraft` pin 范围一致、pin 写入改为 CAS（`SetTLSPins(expect, pins)`）、刷新落在持有 pin 的域并补英文审计摘要、确认框风险项 sanitize 注释 | 草稿 PR，待交叉评审 |
| `claude/phase2-trust-acl-gpo` | #20 的 PR | `protocol/secdesc`（自相对安全描述符/SDDL 解析、权限 GUID 名称表）、`ldapx` 的 `SDFlags` 控件、`service/directory` 的 `ACL`/`Trusts`/`GPOs`（SID/GUID 名称解析与缓存、`directory.read_acl` 敏感读取）、`DirectoryService` IPC、Group Policies 页、LDAP Explorer 的 ACL 标签页、Domains 的信任关系面板 | 草稿；Samba 集成测试覆盖 ACL（与 `samba-tool dsacl get` 逐字对比）与 GPO；**Samba 不允许经 LDAP 创建 trustedDomain，信任关系的真实对象解析只靠单测（及 winlab，未跑）**；SYSVOL 内容留给 #32 |
| `claude/winlab-kvm` | #69（Closes #51） | `deploy/windows-lab` 本机 Windows 域实验环境（libvirt/KVM，域控 + 成员机）、`-tags winlab` 用例、`ldapx` 两处 Windows 实测缺陷修复（GSSAPI AP-REQ mutual 位、`80090346` 分类）、ARCHITECTURE §6.2 回填 | 草稿，待交叉评审 |
| `claude/kerberos-channel-binding` | #21 的 PR | `kerb.Initiator`：自己的 GSSAPI 发起方（mutual-required、LDAPS/StartTLS 上的 `tls-server-end-point` 通道绑定、AP-REP 的 ctime/cusec 校验），取代 #69 的 `mutualGSSClient`；`AuthKerberosSSPI` 协议层（仅 Windows）；`strong_auth_required` / `80090346` 诊断改写；明文 389 签名/封装「不做」的取舍写入 ARCHITECTURE §6.2 | 草稿；Windows 域控实测待验证（winlab 重建后跑 `-tags winlab`，`TestWinlabKerberosOverTLS` 的 strict 期望已改为成功），待决项见 ARCHITECTURE §14 |
| `claude/phase2-ldif-import` | #19 的 PR | `protocol/ldif`（解析/写出，行号定位语法错误、拒绝 control、超限保护）、`service/directory` 的 `PreviewLDIF`/`ImportLDIF`/`ExportLDIF`（试运行、`planDigest` 核对、整批一次 Guard 高风险确认 + 逐条经 #17 写服务执行与审计、失败即停并报告、导出排除敏感属性并折叠 `;range=`）、`access` 新动作 `directory.import`/`directory.export`（批次覆盖 `Grant.Covered`）、`ipc.LdifService`（句柄式文件选择，页面拿不到路径）、LDAP Explorer 的导入/导出对话框 | 草稿；Samba 集成测试覆盖往返、只读、语法错误、口令类属性被拒绝；评审 6115822768 的修订已处理（折行线性解析 + 取消 + 总大小上限、确认框列出全部高风险记录并设单批 30 条上限、导入口令类属性的放开由 #87 单独处理）；Windows 域控上的行为未验证 |
| `claude/typed-objects` | #18 的 PR | `service/directory` 的类型化对象（`ListObjects`/`GetObject`、编辑/启停/解锁/成员/移动/改名/删除/新建）与 `ResetPassword`/`ChangePassword`（仅 LDAPS/StartTLS，`unicodePwd`，恒高风险原生确认）、`ipc.ObjectService`、Users/Computers/Groups/Organizational Units 四个页面 | 草稿；Samba 集成测试覆盖主路径与改密（真实 LDAPS 重置/自改后用新口令绑定、明文连接拒绝）；**未跑 winlab**；Users/Groups/OU 无设计稿，按设计系统实现；移动/删除类型化入口恒为高风险（`MoveRequest.ForceHigh`），`groupType` 从「恒高风险属性」改为仅修改已有对象时高风险 |
| `claude/phase2-range-data` | #22 的 PR | `deploy/samba-ad` 的 Phase 2 种子（`seed-phase2.sh`，仅 dc-strict：5000 对象大 OU、嵌套/成环组、1600 成员大组、9 台不同 OS 计算机、2 个 GPO、委派账号 `p2-helpdesk`/`p2-limited`、LAPS/BitLocker 带值机密数据与 `p2-secret-reader`）、`integration_phase2_test.go`（权限不足、委派范围、机密屏蔽与 RevealSecret、StartTLS 可改密/明文拒绝）、`docs/ipc.md` 错误码补全、README「目录管理使用说明」 | 草稿；已 rebase 到含 #78 的 master，README 补了 LDIF 使用说明（`docs/ipc.md` 的 LdifService 与错误码由 #78 已写，LDIF 沿用 `directory.write_*` 码，无新增）；评审增量修订（范围续取次数上限 `ErrRangeRounds`、断言收紧）已处理；Samba 实测推迟项见 PR 描述「未做」 |
| `claude/phase3-asset-ledger` | #24 的 PR | `store` 的 `0004_assets.sql`（`assets`/`asset_tags`/`asset_favorites`/`asset_probes`/`asset_sync_state`）与仓储，`service/asset`（Guard + 两段式审计；LDAP 增量同步与消失标记；手工设备；标签/备注/收藏；CSV 导入预览 + 错误行报告 + digest 核对；CSV/JSON 导出与公式转义）、`ipc.AssetService`、`access` 新动作 `asset.read/write/sync/import/export` | 草稿；评审修订已做（DC 身份用 `invocationId`、水位取搜索前 `highestCommittedUSN`、CSV 转义覆盖空白/全角、Guard 先于读取、导出 keyset、孤儿资产认领；收尾复核连接代次与 DC 身份，不一致放弃本轮；认领核对域 SID）；Samba 集成测试覆盖增/改/移动/删与往返；**不含**授权状态 `SetAuthorized`（#26）、探测（#25）、Computers 页（#30）。迁移编号 0004 若与并行的 #25/#26 冲突，后合并者顺延编号 |
| `claude/password-two-level` | #93 #94 的 PR（Closes #93、Closes #94） | **凡写口令类属性一律两级原生确认**：单账号 `ResetPassword`/`ChangePassword`、`CreateUser` 的初始口令、计算机账号口令都经 `Guard` 的 `Reconfirm`（第二级文案由 `accountPasswordReconfirm` 后端生成，中英双语，不含口令；第二级取消零写入；两级之间写模式到期/切只读则拒绝写入；审计 `confirm_levels=2`）；`msLAPS-Encrypted*` 导入默认拒绝（`directory.laps_encrypted_attribute`）；写模式到期的拒绝文案改为「写模式已到期…」，不再说「全局只读」；集成用例连续重置两次后断言最早口令 52e；ARCHITECTURE/UI-DESIGN §4.3/§6/ipc/README 统一表述 | 草稿；Samba 集成测试覆盖两级确认、第二级取消保持旧口令、连续两次重置/导入后最早口令 52e、`msLAPS-Encrypted*` 预览无效；**未跑 winlab**；`CreateUser` 带初始口令时新建、`unicodePwd`、最终 UAC 在同一次 Add 里写入，两级确认通过后才发出，任一级取消不留账号；写模式到期的拒绝码为 `access.write_expired`（原为 `access.read_only`，按错误码分支的调用方需同步） |
| `claude/fix-115-computers-p2` | #115 的草稿 PR（Closes #115） | PR #114 合入后的 5 项 P2 与 3 项收尾：分组筛选改为显式 `Filter.group`（精确成员，「未设置」与「未选分组」分开，列表、计数与批量范围同源）；手工设备编辑持久化标签与备注；计算机详情 Terminal 切换 Tab 时保活（`hidden` 而非卸载）；敏感属性各自 30 秒隐藏；`RemoteWorkspace` 按代次丢弃旧设备的在飞输出；范围批量混合放行与阻断的回滚用例 | 草稿，待 CI 与交叉评审；Windows/macOS 窗口与原生确认框未实机验证，交互由 Vitest 覆盖 |
| `claude/issue-86-ldif-range-export` | #86 的草稿 PR（Closes #86） | `ldapx.ErrRangeRounds` 改为结构化错误码 `ldap.range.too_many_rounds`（前端有双语说明，不再落入 `internal`）；续取中途停止分段改报新码 `ldap.range.incomplete`（原来静默返回部分值）；LDIF 导出完整续取大组成员、不设值数上限，超轮次或分段异常则整次中止、不落盘；`ldif.export.sensitive` 文案与 README LDIF 说明修正（文件头注释不列属性名，README 补 64 MiB 上限与乐观并发细节） | 草稿，待 CI 与交叉评审；Samba 靶场新增 P2-HugeGroup（6000 成员）集成用例；范围续取本身只由 fake 覆盖（Samba 不分段），真实 DC 见 #82 |
| `claude/issue-75-nested-priv-group` | #75 的草稿 PR（Closes #75） | 组成员变更的间接特权判定：`write_membership.go` 用 `LDAP_MATCHING_RULE_IN_CHAIN` 一次子树检索判定目标组是否经嵌套组隶属于特权组或 `adminCount=1` 组；`memberOf` 增删与整体替换同样判定；查询失败、超时、结果不完整一律高风险（fail-closed）；LDIF 预览与执行共用同一判定入口，预览每组只查一次；Samba 集成用例覆盖两层嵌套 Domain Admins | 草稿，待交叉评审；未跑 winlab |
| `claude/p4-1-pr2-writes` | 本 PR 的草稿（Refs #31；PR-3 前端合并后关闭 #31） | Issue #31 PR-2 后端写操作：`remote.process_kill`、`remote.service_control`（含 `start`，同为高风险确认）、`remote.service_start_type` 三个动作；只读门禁前移到远程预检之前（只读时零远程连接）；同设备写互斥 fail-fast（`remote.target_busy`，查询不占用）；预检后先释放会话租约再弹原生确认框；写脚本参数只作 Base64 JSON 数据；`KillProcess`/`ControlService`/`SetServiceStartType` IPC；`//go:build winhost` 真实靶机测试（进程、受保护拒绝、测试专用服务启停与依赖） | 草稿，待交叉评审；CI 与 `winhost` 结果待贴入 PR；未跑 winlab；PowerShell 本机无法执行，只在 CI 的 `winhost` 任务中验证；前端（PR-3）未做 |

## Phase 1 遗留（未完成）

1. **#12 实机验证**（issue 仍开着）。CI 只验证了构建、单测与安装包存在，下面两项要在真实 Windows/macOS 上看（Win10 缺 WebView2 已由 #71 处理：启动前检测 + 原生提示 + 退出码 3，安装包结束时引导，实机截图见 `deploy/windows-lab/README.md`，设计取舍见 ARCHITECTURE §12.4）：
   - 窗口与导航锁定（§2.2）、钥匙串读写、MyGo 桥接在生产 CSP（`connect-src 'self'`）下是否正常。
   - 安装包未签名时的系统提示（签名/公证本身在 #49）。
2. **#17 目录写操作（PR 评审中）**：风险收敛为两级、「以只读启动」、目录写服务（增删改/改名/移动）与编辑界面已实现。需要在 Windows 域控上补测（`-tags winlab`，不进 CI）：删除含子树（`LDAP_SERVER_TREE_DELETE_OID`）、跨 OU 移动、`userAccountControl` 等的服务端行为。评审 6112693969 的修订已处理（确认后再判 Guard、高风险属性清单扩充、结果审计失败带 `auditFailed`、启动策略 fail-closed、乐观并发仅客户端比对的说明见 ARCHITECTURE §13.5）；Samba 集成 job 的 apt 源问题由单独的 CI PR 处理。写入重试策略未做：写入请求发出后若连接断开，结果记为 `outcome_unknown`，由操作员重新读取核对，不自动重试。
3. **#62 界面收尾**（PR 评审中）：token、原生外观同步、原生确认框 zh-CN/en 已实现；待负责人决定是否做设计稿 §7 的 hiddenInset 自绘标题栏（需 Windows/macOS 实机验证），原生外观与英文确认框的实机行为未验证。
4. 钥匙串不可用时只拒绝保存凭据，没有「本次会话内存凭据」；要不要做在 #41 决定（ARCHITECTURE §8.2）。

## 下一步

1. **#51 本机 Windows 域实验环境**：已由 PR #69 落地（`deploy/windows-lab/README.md`；`./winlab.sh up` 约 30 分钟，`reset` 约 40 秒）。Kerberos 在 Windows 域控上的实测结论已写入 ARCHITECTURE §6.2；#21 的通道绑定已实现但**未在 Windows 域控上实测**：重建环境后先跑 `TestWinlabKerberosOverTLS`（`default`/`sign`/`strict`）回填 §6.2（`LdapEnforceChannelBinding=1` 与 Server 2025 也尚未测）。#23（WinRM/PSRP spike）同样可以提前做，成员机与域控已开 WinRM。
2. Phase 2 按 ROADMAP 顺序开工：#15（连接管理、分页搜索）→ #16 / #17 / #18 …；#60（证书固定）与 #62（界面收尾）不依赖目录功能，可以并行。
3. #61 合并后：#59 关闭；本文的「在飞分支与 PR」表清空。

## 已决定

- Windows 测试环境：CI `windows-latest` 本机（`-tags winhost`，每个 PR）+ 本机评估版虚拟机域环境（`-tags winlab`，不进 CI）+ Samba 容器（`-tags integration`，LDAP/目录类）。见 ARCHITECTURE §11.2，落地在 #51、#23。
- 安全基线（PR #50 评审后收紧，Phase 1 已实现）：明文 LDAP 上默认不发送凭据（§6.2）；高风险确认只用 Go 侧原生确认框（§3.1）；安全开关不走 `SettingsService.Set`；审计分判定与结果两段；不支持 NTLM 绑定 LDAP；CSP 基线与导航允许清单（§2.2）。敏感属性清单（§8.3）、MCP 工具分级（§8.4）、终端转义序列限制（§10）在各自的 Phase 落地。
- 负责人对设计取舍的决定（2026-11-30，正文在 ARCHITECTURE §3.1、§6.1、§6.4、§10，清单在 ROADMAP 末尾）：界面简体中文 + English，默认中文；写模式限时（默认 45 分钟）；风险只分两级，高风险只用原生确认框；审批人是否须不同于发起人可配置，默认关闭；在线探测 = 定时 + 手动；支持按 SPKI SHA-256 固定域控证书（#60）；许可证 Apache-2.0。

## 需要负责人决定（详见 ARCHITECTURE §14、ROADMAP 末尾）

- PSRP：**已由负责人确认（2026-12-01，#23）**方案③——Phase 3/4 不做 PSRP，WinRS + JSON，终端走 OpenSSH；见 `docs/spikes/winrm-psrp.md`。（本条合并后可清理。）
- 是否需要本地多操作者与双人审批——Phase 5 开始前（#39）。
- PostgreSQL 是否实际实现——Phase 5（#43）。
- 代码签名/公证证书——Phase 6（#49）。
- 实机抽检：请在 Windows 与 macOS 上各装一次 CI 产物，覆盖上面 #12 的三项。

## 已知问题与环境备注

- CI（`.github/workflows/ci.yml`）：ubuntu 一致性检查、windows/macos 构建与测试、Samba AD 集成测试三个 job。只改文档的 PR 也会全量跑。
- `master` 分支未开启保护；合并纪律靠 AGENTS.md 的流程约束。
- 开发机是 Linux：可以跑 Go 测试、前端检查、Samba 集成测试并交叉构建，但不能运行窗口；窗口、钥匙串、安装包行为只能靠 CI 产物与负责人实机抽检。
- 已关闭的 #9、#10、#13 上曾残留 `状态/待办` 标签，已清理。
- 迁移 0002（`domains.tls_pins`，#60）**不支持回滚**：升级后数据库登记了版本 2，旧版程序启动时会因「未知迁移版本」拒绝启动（`internal/store/sqlite/migrate.go`）。要退回旧版只能还原升级前的数据库备份（升级前先复制数据目录）；`ALTER TABLE … ADD COLUMN tls_pins NOT NULL DEFAULT '[]'` 对已有行是安全的，没有数据改写。
- 本机 Samba 靶场的 compose 项目名固定为 `touchad-samba-ad`：多个工作树/线程共用同一套容器，别人 `down -v` 或重建后端口会短暂失联（集成测试大面积 0.00s 失败即此症状），重新 `up -d --build --wait` 即可。
- Phase 2 靶场种子（#22）只在 dc-strict 首次启动时执行（约 +40 秒）；旧卷需要 `down -v` 重建才有 `OU=P2Lab`。`seed-phase2.sh` 可对运行中的 dc-strict 重跑（幂等）。种子里的 GPO 链接不放在 `OU=Corp`（`TestLabGPOsMatchSambaTool` 会改它），禁用用户不要超过 100 个（`TestLabObjectsListAndDetail` 的上限）。
- 范围检索续取（`ldapx.ReadEntry` 的 `member;range=N-*`）在 Samba 上不会被触发（Samba 不分段），目前只有 `rangeread_test.go` 与 `internal/service/directory/ldif_range_test.go` 的 fake 覆盖（后者经导出路径）；真实 Windows DC 的覆盖记在 #82（winlab）。
- #22 推迟项：`directory.write_constraint`/`write_schema`/`write_entry_exists` 的 Samba 实测、MCP 来源的整条剔除路径（MCP Server 在 Phase 6）。
