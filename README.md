# TouchAD

开源、现代化的 **Agentless Active Directory 集中管理平台**，面向**授权的网络安全演练**与**企业运维**。

TouchAD 是一个桌面程序（Windows / macOS），只通过标准协议——LDAP/LDAPS/StartTLS/全局编录、Kerberos、WinRM（WinRS）、SMB、SSH——连接域控制器与域内设备，把目录管理、资产台账、远程运维、任务调度、审计与 MCP Server 放在同一个界面里。被管设备上不需要安装任何 Agent。

> **项目状态：Phase 1–3 主体功能已合并，Phase 4（远程设备管理）进行中。** 现在可以构建并运行桌面程序：管理域连接与凭据，对域控做分阶段连接测试与 RootDSE 识别，查看并校验审计日志，切换只读/限时写模式；目录浏览、用户/计算机/组/OU 管理与 ACL/信任/GPO 只读视图见下文「目录管理使用说明」。任务中心（Phase 5）与 MCP Server（Phase 6）尚未实现，对应页面是注明 Phase 的空态。产物未签名，Windows 与 macOS 实机行为还在验证（[#12](https://github.com/tzf1003/TouchAD/issues/12)）。进度见 [ROADMAP.md](ROADMAP.md) 与 [Issues](https://github.com/tzf1003/TouchAD/issues)。

## 定位与授权使用声明

TouchAD 是管理工具，不是攻击工具：

- **遵循目标环境原有的认证与权限**：它能做的事情，等于你提供的域账号本来就能做的事情。
- **不做认证绕过，不做漏洞利用**，不提供横向移动、持久化、凭据窃取类能力；这类功能的需求与贡献不会被接受。
- 远程管理只针对操作者明确加入**授权清单**的设备；批量操作需要确认目标清单，高风险操作需要二次确认或审批；所有写操作与远程操作都会写入审计日志。
- AI（通过 MCP Server）默认只读，任何执行、改文件、改目录的动作都只能以「提案」形式提交，由人工审批后执行。

**只能在你拥有或已获得明确书面授权的环境中使用 TouchAD。** 在未授权的系统上使用可能违反当地法律；使用者自行承担由此产生的全部责任。仓库里的 Samba AD 实验环境与测试账号仅用于隔离的开发与测试，不得指向真实生产域。

## 功能与进度

Phase 1–3 的主体功能已实现（收尾项见对应 issue），Phase 4 进行中，其余按 Phase 推进。

| 模块 | 内容 | Phase |
|---|---|---|
| 域连接管理 | 多域；LDAP/LDAPS/StartTLS/GC；域账号与 Kerberos；自动识别 Base DN、域名与命名上下文；分阶段连接诊断（DNS/TCP/TLS/认证/RootDSE）；凭据加密 | 1 |
| 域目录管理 | 目录树；用户/计算机/组/OU 管理；属性查看与编辑；LDAP Filter 查询；LDIF 导入导出；信任关系、ACL、GPO 查看 | 2 |
| 资产台账 | 主机信息、在线状态、远程管理服务状态、标签/备注/收藏、授权管理状态；区分 LDAP 计算机对象与实际在线设备 | 3 |
| 远程设备管理 | WinRM（WinRS）、SSH；交互式终端、PowerShell、系统信息；进程、服务、文件、事件日志、网络与磁盘 | 3–4 |
| 任务中心 | 单设备与经审批的多设备任务；队列、并发限制、实时输出、超时、取消、失败诊断、历史 | 5 |
| 权限与审计 | RBAC、项目/演练范围隔离、授权白名单、只读模式、完整审计（哈希链） | 1–5 |
| MCP Server | 只读查询工具 + `propose_management_task`（仅提案，需人工审批） | 6 |

## 目录管理使用说明

以下对应侧边栏的 LDAP 浏览器、用户、计算机、组、组织单位与组策略页面；写操作的安全约束见 [AGENTS.md](AGENTS.md) 与 ARCHITECTURE.md §3.1。

1. **连接**：在「域」页添加域（LDAPS 或 StartTLS；明文 LDAP 默认不会发送任何凭据，要显式勾选「允许明文绑定」才行，且改密码仍然只走加密连接），测试通过后进入其余页面。
2. **只读与写模式**：程序默认以**只读**启动。要修改目录，先到「设置」里开启写模式（限时，默认 45 分钟，到期自动回到只读）；域本身也可以单独标成只读。只读/到期时所有写操作被 Go 侧直接拒绝，直接调 IPC 也绕不过。
3. **浏览与查询**（LDAP 浏览器）：目录树按层懒加载；结果分页并有总量上限（超出会标「已截断」）；LDAP Filter 先在本地校验，语法错误会指出位置且不发请求；可保存常用查询（只存定义，不存结果）、导出 CSV/LDIF。
4. **管理用户/计算机/组/OU**：各页按类型列出，支持名称/状态/操作系统过滤，组可按直接成员或含嵌套成员过滤；对象详情里可修改常用属性、启用/禁用、解锁、重置密码、增删组成员、移动、改名、新建与删除。计算机行是目录里的计算机账户记录，不代表主机在线。
5. **高风险操作**：删除、移动容器、改 `userAccountControl`、重置密码、增删特权组成员（含经嵌套组间接隶属于特权组的组）、读取敏感属性明文等，会先弹**系统原生确认框**，列出风险项；取消即不执行。每次写操作都经 Guard 并写两段审计（判定与结果），审计里不含口令与敏感值。
6. **敏感属性**：LAPS、BitLocker 恢复密码等（ARCHITECTURE.md §8.3）默认显示为「已屏蔽」，需要明文时点「显示」，经原生确认后才取值，只写 DN 与属性名到审计。目录本身对无权账号隐藏这些属性，此时显示为空。
7. **ACL / 信任 / GPO**：只读查看对象的安全描述符、域间信任关系与组策略链接；不读 SYSVOL 文件。
8. **LDIF 导入导出**（LDAP 浏览器）：导入先经系统原生对话框选文件（页面拿不到路径）。文件大小上限 **64 MiB**，超出直接拒绝、请拆分后再导入；单个文件最多 20000 条记录（超出则整个文件拒绝）；单条记录最多 20000 行或 8 MiB，单行（展开折行后）最长 256 KiB，超限或语法错误的记录标为无效。存在无效记录时默认拒绝开始导入，勾选「跳过检查未通过的记录，继续导入其余记录」才只导入其余记录。再**试运行**——逐条对照目录当前状态列出将新增/修改/删除/改名/移动的记录与风险，不写目录，只读模式下也能预览；确认导入时整批只弹**一次**原生高风险确认（写明记录总数、各类操作计数和每条高风险记录），高风险记录超过 30 条要拆分文件；随后逐条走写服务并各自两段审计，默认遇到第一个错误即停并报告已执行/未执行，可中途取消（已执行的不回滚）。预览之后文件或目录变了会拒绝导入，需重新预览。**对象按 DN 定位**（DN 由目录服务器解析，不靠 objectGUID 查找）。**乐观并发**（#85）：预览时，已存在的修改/删除/改名目标记下 `objectGUID` 与 `uSNChanged` 并计入 `planDigest`；确认导入时重新分析，`planDigest` 不一致（文件，或这些目标的状态，变了）则整批拒绝（`directory.write_conflict`）；逐条执行时写服务再次核对，`objectGUID` 或 `uSNChanged` 不符则只这一条以 `directory.write_conflict` 中止（默认即停）。同一文件里前面成功写入的记录会刷新后面记录的期望值，新建对象没有 `objectGUID` 期望。比对在客户端完成（读后再写，LDAP 没有「仅当未变才写」的服务端条件），两者之间仍有一个往返的 TOCTOU 窗口，见 ARCHITECTURE §13 的 LDIF 行。导入允许写 `unicodePwd`/`userPassword` 等口令类属性（#87）：含这类属性的记录一律判为**高风险**，**不并入**整批的那一次确认，而是追加**两级原生确认**（凡写口令类属性——单账号改密/重置、新建用户的初始口令、计算机账号口令、LDIF 导入——一律如此）（第一级列出整批与这些对象、属性名，第二级再确认「不可撤销」；确认框只列对象 DN 与属性名，不显示值，任一级取消即整批不写）；只在 LDAPS/StartTLS 上写，明文连接上预览即判无效；`unicodePwd` 只能写在用户/计算机账号上、值须是合法的带引号 UTF-16LE 口令，且不能在同一条记录里又设 `PASSWD_NOTREQD`；账号**原本**就带该位时导入不隐式改 `userAccountControl`，但两级确认框会逐个列出这些账号并提示「该账号允许空口令，重置后仍保留此标志」，审计也记录这条提示；清除 `userPassword`（删除/空值替换）同样按口令属性处理；`supplementalCredentials`、`dBCSPwd`、`ntPwdHistory`、`msDS-KeyCredentialLink`、`msTPM-OwnerInformation`、`msFVE-KeyPackage` 等由目录派生/保管的口令与凭据材料，以及 Windows LAPS 的 `msLAPS-Encrypted*` 密文（属性名先按 AttrBase 规范化，`;binary`、OID 写法同样认）仍然拒绝并说明原因。口令值不进预览、确认框、审计、日志与错误信息，解析出的副本在用后尽力清零。导出走原生保存对话框；LAPS、BitLocker 等敏感属性与口令类属性**一律不导出**。文件头注释只说明「已按屏蔽规则排除」、不列属性名，被排除的属性名在导出结果界面与审计记录里给出。超过服务器单次返回上限的多值属性（如成员很多的大组）按 `;range=` **续取到完整**，不设值数上限；续取轮数超过上限，或服务器中途停止分段，则整次导出中止（`ldap.range.too_many_rounds` / `ldap.range.incomplete`），不留文件、不写部分结果，不会静默截断。条目数超过「最多导出条数」时同样标为截断、界面提示文件不完整。导出是完整的，但导入还有写入侧的限制，两者在预览里都是显式报错、不是悄悄少写：单次修改里单个属性的值超过写入上限（`internal/service/directory/write_classify.go` 的 `maxValuesPerChange`，当前为 5000 个）时，该记录标为无效并写明属性名，所以成员超过上限的大组导出后不能原样导入；单条记录超过上面的 20000 行或 8 MiB 时标为无效的「记录过大」。

练习用的靶场数据（≥5000 对象的大 OU、嵌套组、委派账号、带值的机密属性…）见 [deploy/samba-ad/README.md](deploy/samba-ad/README.md)。

## 技术栈

- **Go** + [**MyGo**](https://github.com/egoist/mygo)：纯 Go、无 cgo 的桌面框架，使用系统 WebView（macOS WKWebView / Windows WebView2），前端通过 typed IPC 与流式通道调用 Go 服务。
- **前端**：React + TypeScript + Vite + Tailwind CSS + shadcn/ui；终端使用 xterm.js。
- **数据库**：SQLite（`modernc.org/sqlite`，纯 Go），仓储接口预留 PostgreSQL。
- **协议**：`go-ldap/ldap`、`jcmturner/gokrb5`、`masterzen/winrm`、`golang.org/x/crypto/ssh`、`hirochachacha/go-smb2`（Phase 4 规划，尚未引入）。
- **凭据**：AES-256-GCM 信封加密，主密钥保存在系统钥匙串（macOS Keychain / Windows Credential Manager）；明文不入库、不进日志。
- **MCP**：`modelcontextprotocol/go-sdk`（Phase 6 规划，尚未引入）。

选型理由、分层与安全设计见 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 支持的平台

| 平台 | 说明 |
|---|---|
| Windows 10 / 11 | Windows 10 需要 [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)（Windows 11 自带） |
| macOS | Apple Silicon 与 Intel |

不提供 Linux 桌面版、网页版或 Docker 部署形态。Docker 只用于运行隔离的 AD 实验环境以做集成测试。

## 构建与开发

环境要求：Go ≥ 1.27.3（版本低时 Go 工具链会按 `go.mod` 自动下载）、[Bun](https://bun.sh)；集成测试另需 Docker。应用只面向 Windows 与 macOS；Linux 上可以跑 Go 测试、前端检查与集成测试，也能交叉构建，但不能运行窗口。

```sh
bun install            # 安装前端与 MyGo CLI 依赖（在仓库根目录）
bun run dev            # 开发运行（mygo dev，热重载）
bun run generate       # 改动 Go 绑定后重新生成 frontend/src/mygo.ts
bun run build          # 构建当前平台的应用产物到 build/（Windows 安装包 / macOS app、dmg）

go vet ./... && go test ./...        # Go 检查与单元测试（含 internal/archtest 的分层与策略检查）
bun run --cwd frontend lint && bun run --cwd frontend typecheck && bun run --cwd frontend test

# 对隔离的 Samba AD 实验环境运行集成测试（说明见 deploy/samba-ad/README.md）
docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
go test -tags integration ./internal/protocol/... ./internal/service/...
docker compose -f deploy/samba-ad/compose.yaml down -v
```

CI 产物（未签名）在每次运行的 Artifacts 里：macOS 首次打开需要在「隐私与安全性」里手动放行，Windows 会有 SmartScreen 提示。

## 文档

| 文档 | 内容 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 架构、分层、数据模型、协议层、IPC 清单、安全设计、需求追踪表 |
| [ROADMAP.md](ROADMAP.md) | Phase 1–6 的范围、验收标准与对应 issue |
| [AGENTS.md](AGENTS.md) | 协作规范（issue → 分支 → 草稿 PR → 交叉评审 → 合并） |
| [HANDOFF.md](HANDOFF.md) | 在飞状态快照 |
| [docs/ipc.md](docs/ipc.md) | 页面 ↔ Go 的 IPC 接口：服务、方法、错误码、事件、Channel 约定 |
| [docs/design/](docs/design/) | 设计系统（`DESIGN-SYSTEM.md`）与界面设计说明（`UI-DESIGN.md`）；可交互静态稿与截图在顶层 [design/](design/) |
| [DESIGN.md](DESIGN.md) | 改界面前先读：设计令牌去哪查、可复用组件清单、代码与设计稿的已知不一致 |
| [docs/plans/](docs/plans/) | 功能的实施计划与取舍记录 |
| [docs/spikes/](docs/spikes/) | 选型与可行性评估记录，例如 WinRM/PSRP 的取舍 |
| [deploy/samba-ad/README.md](deploy/samba-ad/README.md) | 隔离的 Samba AD 实验环境：域控的端口、配置与测试账号 |
| [deploy/ssh-lab/README.md](deploy/ssh-lab/README.md) | SSH 连接器的隔离靶机（公开测试凭据，仅限实验环境） |
| [deploy/windows-lab/README.md](deploy/windows-lab/README.md) | 本机 Windows 域实验环境（`-tags winlab`，不进 CI） |

## 参与贡献

所有改动从 issue 开始，流程与工程约定见 [AGENTS.md](AGENTS.md)。请特别注意：不提交任何密钥或真实域凭据；产品代码路径里不返回伪造数据；来自目标环境的数据一律按纯文本渲染。

## 安全问题报告

如果发现安全漏洞，请不要在公开 issue 里贴出细节或利用方式。私密报告渠道尚未建立（将在首个可用版本发布前补上 `SECURITY.md`）；在此之前请先开一个不含细节的 issue 请维护者联系你。

## 许可证

本项目以 [Apache License 2.0](LICENSE) 授权。版权所有 © 2026 tzf1003，版权声明见 [NOTICE](NOTICE)。源文件不逐个添加许可证头注释。第三方依赖各自的许可证见 ARCHITECTURE.md §2。
