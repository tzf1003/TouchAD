# TouchAD 架构设计

> 状态：Phase 1 已实现并合并（2026-11-30），本文已按实现核对；Phase 2 及以后的内容是设计基线。设计变更须通过 PR 修改本文并说明理由。
> 相关文档：[ROADMAP.md](ROADMAP.md)（阶段与 issue）、[AGENTS.md](AGENTS.md)（协作规范）、[HANDOFF.md](HANDOFF.md)（在飞状态）。

TouchAD 是一个开源、现代化、面向**授权网络安全演练及企业运维**的 Active Directory 集中管理平台。它以**桌面程序**形态运行，**Agentless**：只通过标准协议（LDAP/LDAPS/StartTLS/GC、Kerberos、WinRM（WinRS）、SMB、SSH）连接域控及域内设备，遵循目标设备原有的认证与权限，**不做认证绕过，不做漏洞利用**。

## 1. 设计目标与非目标

目标：

1. 真实协议连接，不用 Mock 数据冒充真实结果（fake 只允许出现在 `_test.go`）。
2. 协议层与业务层、UI 层解耦：协议层是独立接口，被 UI、任务调度器、MCP Server 共用。
3. 所有写操作与远程操作经过「只读模式 → 授权范围 → 权限 → 风险确认/审批 → 审计」统一入口（Guard）。
4. 凭据加密存储，主密钥在系统钥匙串，明文不进库、不进日志、不经 IPC 返回。
5. 只支持 Windows 与 macOS 桌面；纯 Go、无 cgo，任何一台机器可交叉编译。

非目标：

- 不提供 Linux 桌面版、网页版（B/S）或 Docker 部署形态（Docker 仅用于隔离 AD 实验环境跑集成测试）。
- 不提供任何漏洞利用、认证绕过、横向移动、持久化类能力；不接受 NT 哈希、导出的票据等「非本人口令/密钥原文」形式的凭据做认证（不做 pass-the-hash / pass-the-ticket）。
- 不在被管设备上安装 Agent。

## 2. 技术栈与选型

| 领域 | 选择 | 许可证 | 说明 |
|---|---|---|---|
| 语言 | Go（`go.mod` 固定，≥ 1.27.3） | BSD-3 | MyGo v0.10.0 的最低要求；`GOTOOLCHAIN` 自动下载 |
| 桌面框架 | [MyGo](https://github.com/egoist/mygo) v0.10.0（web 前端窗口） | MIT | 纯 Go、无 cgo；系统 WebView（macOS WKWebView / Windows WebView2）；typed IPC |
| 前端 | React + TypeScript + Vite + Tailwind CSS v4 + shadcn/ui；终端 xterm.js | MIT | 包管理与脚本用 Bun（与 MyGo 工具链一致） |
| 数据库 | SQLite（`modernc.org/sqlite`，纯 Go） | BSD-3 | 仓储接口抽象，预留 PostgreSQL（`jackc/pgx`，P5） |
| LDAP | `go-ldap/ldap/v3` | MIT | 含 GSSAPI 客户端接口；能力边界见 §6.2 |
| Kerberos | `jcmturner/gokrb5/v8` | Apache-2.0 | 密码/keytab 路径，全平台，自带 GSSAPI 发起方（mutual-required、tls-server-end-point 通道绑定、AP-REP 校验）；Windows 加域机的 SSPI 路径（当前登录用户、带 channel binding）已有协议层实现、未接入界面，见 §6.2 |
| WinRM/PSRP | `masterzen/winrm` 仅作 WinRS 命令层与参考实现；WinRM 传输层（NTLM/Kerberos 消息封装、TLS 固定、并发/取消）自有（#23 spike 结论）；PSRP 不做（已由负责人确认，2026-12-01，#23），见 §6.3 | Apache-2.0 | `docs/spikes/winrm-psrp.md` |
| SSH | `golang.org/x/crypto/ssh` | BSD-3 | |
| SMB | `hirochachacha/go-smb2` | BSD-2 | |
| MCP | 官方 `modelcontextprotocol/go-sdk`（P6 复评 `mark3labs/mcp-go`） | MIT | |
| 钥匙串 | `mygo.Secrets`（macOS Keychain / Windows Credential Manager） | — | 经 `secret.KeyStore` 接口隔离 |
| 打包 | `mygo build`：macOS `.app`/`.dmg`，Windows NSIS 安装包 | — | 见 §12 |
| 集成测试环境 | Docker Compose + Samba AD DC；CI `windows-latest` 本机；本机评估版 Windows 域虚拟机 | — | 仅测试用，不属于应用本体，分工见 §11.2 |

新增第三方依赖须在 PR 中说明理由与许可证（见 AGENTS.md）。仓库自身以 Apache-2.0 授权（见 `LICENSE`）。

### 2.1 MyGo：web 前端窗口 vs 原生 `ui` 包（取舍）

MyGo 每个窗口可以显示 **web 页面**或**原生 UI（Go 的 `ui` 包，GPU 绘制）**，同一应用可混用。

**结论：主界面使用 web 前端窗口。** 理由：

1. **终端体验**：需要多标签交互式终端，xterm.js 是成熟方案（ANSI/256 色/选择/搜索/resize），`ui` 包没有对等的终端组件。
2. **数据密集型界面**：目录树、虚拟滚动表格、属性编辑器、LDIF/PowerShell 代码编辑器在 web 生态里有现成高质量组件；shadcn/ui 能快速得到「专业简洁、深浅色」的界面。
3. **前端工程化**：Tailwind + shadcn/ui + TypeScript 的组件与主题体系成熟；`mygo generate` 生成的 typed 客户端让 IPC 类型安全。
4. **与 Go 解耦**：UI 只是 typed IPC 的消费者，业务全在 Go 服务；MCP 复用同一批服务。

代价与风险：

- 依赖系统 WebView：Windows 10 需要 WebView2 Runtime（Windows 11 自带）。缺失时的处理见 §12.4（启动前检测并原生提示、安装包结束时引导，#71）。
- web 页面是「应用自己的页面」，MyGo 允许其调用全部绑定方法，因此必须遵守 §2.2 的信任边界约束。
- 原生 `ui` 包启动更快、内存更小；若后续出现性能瓶颈（超大目录树/日志），可对单个窗口或面板改用 `ui` 包（MyGo 支持混用），不需要推倒重来。

### 2.2 MyGo 带来的硬约束（已对照 v0.10.0 文档、源码与本地 spike 验证）

| 事实 | 对设计的约束 |
|---|---|
| 可信页面可以调用**全部**绑定方法。按源码（`Window.isTrusted`），可信的有：应用自己的前端来源、`file:`、`about:`、任何经 `mygo.Protocol` 注册的自定义协议、`PageOptions.TrustedOrigins` 列出的来源；开发构建（`IsDev()`）还信任 `localhost`/`127.0.0.1`/`::1` 上**任意端口**的 http(s) 页面。跨源 iframe 不能调用 Go，但同源子框架（如 `srcdoc`）可以经 `parent` 触达桥接对象 | ① 来自目标环境的字符串一律按纯文本渲染，禁止 `dangerouslySetInnerHTML`；窗口不加载第三方/用户提供的 HTML。② 不设置 `TrustedOrigins`；**不注册任何用于预览目标数据（LDIF、GPO、导出文件、日志）的自定义协议**，需要查看文件内容时由 Go 读取后作为文本数据经 IPC 返回。③ 发布产物必须是非开发构建；开发构建只用于连接实验环境。④ 生产构建的 `index.html` 用 `<meta http-equiv>` 设置 CSP（MyGo 自身不设 CSP），禁止子框架，基线见表后 |
| 页面默认可以导航到任意地址，导航到可信 URL 的页面即获得信任；`window.open`/`target=_blank` 的 http(s) 链接默认交给系统浏览器 | 主窗口用 `OnWillNavigate` 做**允许清单**：只放行应用前端自身来源（macOS `mygo://localhost`、Windows `http://mygo.localhost`；开发构建另加 `devUrl`），其余一律取消——显式包括 `file:`、`about:`、`data:`、`javascript:` 与任何自定义协议；`SetWindowOpenHandler` 拒绝新窗口。外链只允许经显式的「在浏览器打开」动作：Go 校验为 http(s) 后用 `mygo.Shell.OpenExternal` 交给系统浏览器 |
| `mygo.Dialog.Message` 由 Go 弹出系统原生消息框，内容与结果都不经过页面 | 高风险确认与审批用原生确认框完成（§3.1），页面脚本无法替操作员点击 |
| `mygo generate` 会**构建并运行应用**直到 `App.Run`（设置了 `MYGO_GENERATE`），写出客户端后返回 | `main` 在 `App.Run` 之前**只做绑定与装配，不得有副作用**；打开数据库、迁移、访问钥匙串全部放在 `App.WhenReady` 之后 |
| 绑定方法的错误到达页面时只有 `message` 与 `method`（`CallError`） | 结构化错误需要自定义线格式，见 §7.2 |
| `*mygo.Channel[T]` 只能作为参数，只能 Go → 页面，一个 Channel 只服务一次调用；页面离开后 `Send` 返回 `mygo.ErrChannelClosed` | 双向交互（终端）用「输出走 Channel + 输入走普通方法」，见 §7 |
| `mygo.Secrets` 单条 ≤ 2560 字节；服务名为应用 identifier；`mygo dev` 运行的应用 identifier 带 `.dev` 后缀；不支持的平台返回 `errors.ErrUnsupported`；未用同一身份签名的重建应用在 macOS 上会被再次询问钥匙串授权 | 钥匙串只存 32 字节主密钥（§8.2）；开发版与正式版的数据与密钥天然隔离；未签名产物（P1–P5）在 macOS 每次更新后可能重复弹出钥匙串授权，属已知现象，签名后消失（#49） |
| `mygo build` 默认 `CGO_ENABLED=0`，任何机器可编译所有平台；macOS 签名/公证/dmg 需要 macOS，Windows NSIS 安装包需要 NSIS（Ubuntu 可 `apt-get install nsis`） | CI 矩阵见 §12 |
| 前端来源：macOS 为 `mygo://localhost`，Windows 为 `http://mygo.localhost` | 前端路由用 Hash Router；不依赖具体 origin |

CSP 基线（生产构建的 `frontend/index.html`，CI 对 `frontend/dist/index.html` 断言，#3 #12）：

```
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
connect-src 'self'; object-src 'none'; base-uri 'none'; frame-src 'none'; form-action 'none'
```

- 脚本指令不得出现 `'unsafe-inline'`、`'unsafe-eval'` 或任何远程来源。若 xterm.js 等组件确需内联样式，只允许给 `style-src` 加 `'unsafe-inline'` 并在 PR 里说明。
- `frame-ancestors` 不能经 `<meta>` 设置，不依赖它；`frame-src 'none'` 使页面内不存在任何子框架。
- 开发模式（Vite 热重载需要内联脚本与 WebSocket）由开发服务器使用放宽的策略，不影响生产构建。生产构建的 `frontend/index.html` 就是上面这条基线，由 `internal/archtest` 的 `TestCSPBaseline*` 守护（CI 对构建产物 `frontend/dist/index.html` 再查一遍）。MyGo 的桥接在 Windows/macOS 实机上是否需要额外的 `connect-src` 来源尚未实测，留在 #12；需要时更新本节与测试。

工程布局（`cmd/touchad` + `frontend/` 工作区 + 根目录 `mygo.config.ts`）已用 spike 验证：`mygo generate` 写出 `frontend/src/mygo.ts`，在 Linux 上 `mygo build -platform windows/amd64,darwin/arm64 -skip-installer` 产出 `.exe` 与 `.app`。

## 3. 总体分层

```
┌────────────────────────────────────────────────────────────────────┐
│  UI 层（frontend/）React + TS：只调用 typed IPC，不含业务逻辑       │
└──────────────▲─────────────────────────────────────▲───────────────┘
               │ MyGo typed IPC（方法/Channel/事件） │ MCP（回环，令牌）
┌──────────────┴─────────────────────────────────────┴───────────────┐
│  接口层 internal/ipc  /  internal/mcpserver                          │
│  参数校验、DTO 转换、调用者身份（Actor）、错误编码；不含业务规则      │
├────────────────────────────────────────────────────────────────────┤
│  应用服务层 internal/service/*                                       │
│  domain · directory · asset · remote · task                         │
│  业务编排；所有写操作/远程操作必经 Guard                              │
├──────────────────────────────┬─────────────────────────────────────┤
│  权限层 internal/access       │  会话层 internal/session             │
│  Guard：只读/范围/RBAC/审批    │  连接池、连接状态机、空闲回收         │
├──────────────────────────────┴─────────────────────────────────────┤
│  协议连接层 internal/protocol/*（独立接口，无业务依赖）                │
│  netprobe(dns/tcp/tls) · ldapx · kerb · winrm · sshx · smbx         │
├────────────────────────────────────────────────────────────────────┤
│  基础设施 internal/store（仓储+迁移）· internal/secret（加密/钥匙串） │
│  internal/audit · internal/redact · internal/platform                │
└────────────────────────────────────────────────────────────────────┘
```

需求里的「资产层」「任务调度层」分别落在 `service/asset`、`service/task`：它们与其他应用服务同级，都通过 Guard 与协议层工作，不单独成包层。

依赖规则（Phase 1 起由 CI 的导入检查保证，#12）：

- 上层可依赖下层，**下层不得依赖上层**；`protocol/*` 不依赖 `store`、`service`、`access`、`ipc`。
- `ipc` 与 `mcpserver` 是同级的「入口适配器」，二者只依赖 `service`（及其 DTO 所需的公共类型），**不得**直接触碰 `protocol` 或 `store`。这保证 AI（MCP）与 UI 走同一条受 Guard 保护的路径。
- `mygo` 包只允许被 `cmd/touchad`、`internal/ipc`（绑定服务、`Channel`、事件）、`internal/platform`（钥匙串、路径、主题、锁屏事件）导入。`service` 及以下保持框架无关：流式输出通过普通 Go 接口（如 `type Sink[T any] interface{ Send(T) error }`）注入，`ipc` 把 `*mygo.Channel[T]` 适配成 `Sink`；事件同理由 `ipc` 订阅服务层的通知后 `Broadcast`。这样除 `ipc`/`platform` 外的所有包可以在无窗口环境下 `go test`。

### 3.1 Guard：统一的授权入口

所有会改变目录、改变远程设备、连接远程设备、读取敏感数据或放宽安全开关的操作都经过 `access.Guard.Check(ctx, Request)`：

```
Request{ Actor, Action, ProjectID, DomainID, TargetHost?, TargetDN?, Risk, Summary }
  1. 只读模式     全局只读（默认开启；写模式限时，到期自动回到只读）/ 域级只读 → 拒绝写类 Action（「开启写模式」这个 Action 本身除外，它走第 4 步）。
                  台账本地写入（标签/备注/收藏/手工设备，`asset.write/sync/import`）不受只读模式限制，仍受 RBAC 并写两段式审计——它们只改本机数据库，不改目标环境；
                  改变「设备能否被管理」的授权状态（#26 `SetAuthorized`）是独立动作：授权（放宽）是高风险、受只读约束、两级原生确认；取消授权（收紧）不受只读约束、不弹框（T4）；P6 的 MCP 拒绝 `asset.write/sync/import`
  2. 授权范围     域与设备必须在当前项目的授权白名单内（默认拒绝）
  3. RBAC         Actor 的角色是否具备 Action
  4. 风险         Risk=high → Guard 经 Confirmer 弹出系统原生确认框，操作员确认后才放行；
                  调用者不是本机操作者（mcp:*、system）时没有确认框，直接拒绝
                  多设备任务、MCP 发起的写/执行 → 只能进入审批流程（提案/待审批任务），批准同样经原生确认框
                  审批人是否须不同于发起人是配置项，默认关闭：单操作者下由本人在原生确认框里确认（见下）
  5. 审计（判定） 无论允许/拒绝都写一条判定记录，含原因与 request_id
返回 Grant；动作结束后调用方必须调用 Grant.Finish(结果)，追加一条结果记录（同一 request_id，§8.3）
```

**高风险确认与审批不经过页面。** 页面是可信但可能被注入的一方（§2.2、§8.1）：如果确认凭证由页面经 IPC 申请再回传，注入的脚本可以自己申请、自己批准。因此：

- `access.Confirmer` 是 Go 接口，`internal/platform` 用 `mygo.Dialog.Message` 实现：父窗口为发起调用的窗口，默认按钮与 Esc 都是「取消」，破坏性按钮单独标记。对话框文字由 Go 根据 `Request` 生成（动作、目标数量与前若干项、内容摘要的 SHA-256 前缀），目标环境字符串去除控制字符并截断后显示；但安全降级/风险项（`Request.Risks`/`RisksEN`）逐条完整列在正文里，不与摘要一起截断——操作员必须看到自己确认的每一个风险项（英文缺失或条数不一致时回退中文，宁可语言不对也不少一条）。
- 确认结果只在 Go 内部传递，不签发任何可由页面持有的凭证；IPC 没有「确认」「签发凭证」类方法。`TaskService.Approve`、`McpService.Approve` 的含义是「请求批准」，是否批准取决于随后弹出的原生确认框。
- 完整的目标清单与内容仍在页面里审阅；原生确认框显示的摘要与页面显示的摘要一致，供操作员核对。
- 局限：这防的是页面脚本冒充操作员，不防本机同一用户下能操纵窗口的其他程序（§8.1 最后一行）。
- 单元测试使用 `_test.go` 里的 fake `Confirmer`。

**风险只有两级（负责人已决定）。** `Risk` 取「普通写」与「高风险」两级，由 Go 侧的动作注册表定义，界面只展示、不能修改。普通写经 Guard（只读、范围、RBAC）并写审计，不弹确认框；高风险在此之上由原生确认框确认。高风险确认只有原生确认框这一种形式，不再叠加页面内的输入确认（例如让操作员输入对象名或数量）；唯一的加码是「凡写口令类属性一律两级确认」：仍是两次原生确认框，不是页面输入（见本文「凡写口令类属性一律两级原生确认」条）。页面可以在弹框之前展示审阅信息（目标清单、将要发送的变更），那是帮助核对，不算确认。Phase 1 实现里的枚举有 `low`/`medium`/`high` 三个值，其中 `medium` 没有独立行为，在 #17 收敛为两级。

**组成员变更的间接特权判定（#75）。** 组成员增删判定高风险时，除目标组自身是否特权（静态 RID 清单 `privilegedRIDs` 与 `adminCount=1`）外，还检查目标组是否经嵌套组间接隶属于特权或受保护组：`internal/service/directory/write_membership.go` 对每个目标组发起一次子树检索，过滤器为 `(|(distinguishedName=T)(member:1.2.840.113556.1.4.1941:=T))`（`LDAP_MATCHING_RULE_IN_CHAIN`），基准为域命名上下文；任一祖先组为特权或 `adminCount=1` 即判高风险，并逐组列出原因。对象自身的 `memberOf` 增删同样纳入（加入或移出特权组即高风险）；整体替换或清空 `memberOf` 无法列出受影响的组，不做查询，直接判高风险。查询失败、超时或取消、结果被服务器大小上限截断（`SizeLimited`）或达到 1000 行上限、目标不在域命名上下文内或不存在、某组的 `memberOf` 指向本域之外的组（如林根域的 Enterprise Admins）或以分段形式返回时，一律按高风险 fail-closed，绝不降级为普通写。LDIF 导入的预览对同一组只查询一次（预览不写入）；批内改名或移动过的组按移动前的真实 DN 查询（批内新建的对象尚不在目录里，不做映射），原因文字里的祖先按名称排序，使预览与执行的结论一致；执行时逐条重新判定，执行风险原因超出预览里确认过的范围则拒绝该条（`errRiskEscalated`，返回 `directory.write_conflict`）。已知限制：`DnsAdmins` 没有固定 RID，无法识别；只读域控组（RID 521）不在 `privilegedRIDs` 中；同一份 LDIF 里较早记录新建的嵌套关系对预览不可见，由执行阶段拒绝；孤立的 `adminCount=1` 按特权处理（偏安全侧）。

**写模式限时（负责人已决定）。** 全局默认只读，状态读不出来时按只读处理。开启写模式是高风险 Action（`AccessService.EnableWriteMode(minutes)`，原生确认框 + 审计），默认时限 45 分钟，可选 1 分钟到 8 小时。截止时间持久化，每次判定都拿截止时间与当前时间比较，不依赖定时器：到期后新的写类 Action 即被拒绝，已经放行、正在执行的动作不被打断，并补写一条 `system` 审计（`write_mode_expired`）。延长等于重新开启，同样要确认；随时可以手动回到只读（`AccessService.SetReadOnly()`），立即生效并写审计。标题栏显示剩余时间。域级只读（`domains.read_only`）是持久开关，不受时限影响；全局与域级任一生效，对该域的写就被拒绝。设计稿 Settings 里的「以只读启动」（默认开启：应用启动时丢弃未到期的写模式窗口；关闭它是高风险动作）已在 #17 落地。

**审批人是否须不同于发起人（负责人已决定：可配置）。** 配置项「审批人须不同于发起人」默认**关闭**。关闭时是单操作者模式（Phase 1 起的默认形态）：高风险动作与多设备任务由本人在原生确认框里确认后直接执行，不产生审批请求。开启后，这些动作在发起人确认之后进入另一位操作者的审批列表，由后者经原生确认框批准；发起人批准自己的请求会被拒绝（`access.approver_required`）。开启是收紧，立即生效并写审计；关闭是高风险 Action，而且这一个动作允许本人确认，否则开启后没有人能关掉它。Phase 1 是全局配置项（`AccessService.SetDistinctApprover`，安全键 `sec.distinct_approver`），此时还没有第二个审批通道，开启后高风险动作一律被拒绝，所以只是预留；Phase 5（#37 #39 #40）提供多操作者与审批列表之后才有实际用途，并改为按项目配置，可批准的操作者不足两人时界面给出提示。有两种情况不受这个开关影响：MCP/AI 发起的写与执行始终只生成提案、由人批准（§8.4）；调用者不是本机操作者时没有确认框，直接拒绝。

**安全开关不走通用设置接口。** 开启写模式（即关闭全局只读）、关闭域级只读、开启跳过 TLS 校验、开启明文 LDAP 绑定（§6.2）、固定/替换/移除域控证书指纹（§6.1）、关闭「审批人须不同于发起人」、启动 MCP Server 都是高风险 Action，各有专门的方法（`AccessService.EnableWriteMode`、`AccessService.SetDistinctApprover`、`DomainService.Update` 中的安全降级字段、`DomainService.PinCertificate`/`UnpinCertificate`、`McpService.Start`），经 Guard、原生确认框并写审计。`SettingsService.Set` 只接受键白名单（主题、语言、表格密度等界面偏好），改不了任何安全开关。收紧类变更（回到只读、缩短写模式时限、恢复 TLS 校验、开启审批人约束）不需要确认，但同样写审计。

分期落地（**接口从 Phase 1 起就是最终形态**，业务代码不得绕过）：

| Phase | Guard 能力 |
|---|---|
| P1（#6 #9） | 只读模式（全局默认只读、写模式限时，默认 45 分钟；域级只读）+ 两段式审计 + 单操作者 + `Confirmer`（原生确认框），覆盖 P1 已有的高风险动作：开启写模式、开启跳过 TLS 校验、开启明文 LDAP 绑定；「审批人须不同于发起人」配置项（默认关闭）；范围与 RBAC 步骤为「默认项目内全部允许」的显式策略实现 |
| P2（#17 #60 #75） | 目录高风险写操作（删除/移动、重置密码、批量修改）的确认；读取敏感属性（§8.3）；风险等级收敛为两级、「以只读启动」（#17）；固定域控证书（§6.1，#60）；组成员变更的间接特权判定（嵌套组与 `adminCount`，§3.1，#75） |
| P3（#26） | 域/设备授权白名单（远程操作默认拒绝未授权设备） |
| P4（#31 #32） | 远程高风险动作（终止进程、停止/禁用服务、删除或覆盖文件）的确认 |
| P5（#37 #39 #40） | RBAC、项目范围隔离、审批流（多操作者审批列表；审批人约束改为按项目配置） |
| P6（#44 #46） | MCP 调用者（只读 + 提案） |

### 3.2 调用者身份（Actor）

TouchAD 是单机桌面程序，没有服务端登录。`Actor` 有三类，全程写入审计：

| Actor | 来源 | 说明 |
|---|---|---|
| `local:<operator>` | 应用窗口（IPC） | P1 为单一默认操作者（取自操作系统用户名，可在设置中改显示名）；P5（#39）引入本地操作者档案、角色与应用锁（解锁口令 Argon2id），多操作者是否需要由负责人决定（§14） |
| `mcp:<client>` | MCP Server | 每个客户端独立令牌，默认只读（P6） |
| `system` | 后台作业 | 台账同步、在线探测、连接回收等 |

RBAC 约束的是「应用内的动作」，不替代目标环境的权限：对域与设备的实际权限始终取决于所用凭据在目标环境中的权限。

### 3.3 连接状态管理（统一）

所有协议连接（LDAP、WinRM、SSH、SMB）由 `internal/session` 统一管理，状态机一致：

```
idle → connecting → connected ⇄ degraded(重连中) → disconnected
                 ↘ auth_failed / unreachable / tls_error（带 §6.5 的诊断）
```

- 连接按（项目, 域/设备, 协议, 凭据）键缓存复用；空闲超时回收；锁屏（`mygo.Power.OnLockScreen`）、会话超时、切换只读模式、凭据变更时主动回收并清零内存凭据。
- 状态变化经服务层通知 → `ipc` 广播事件（`domain:status`、`remote:status`），界面只展示真实状态，不做乐观假设。
- P1 的域连接测试是「一次性拨号」，不进池（#7 #9）；连接池与状态机在 P2-1（#15）落地（`internal/session` 的泛型 `Manager[C]`，目录服务用它缓存 `ldapx.Conn`）并在 P3（#27）复用到远程会话。
- 池的约定（#15）：键 = `域ID|协议`（当前只有一个项目；多项目隔离见 §5.1），另带配置指纹（域与凭据的 `updated_at`），指纹变化即回收重建；同键并发拨号合并为一次（single-flight）；连接错误经 `Invalidate` 置 `degraded`，下一次读取透明重连一次，失败按诊断阶段归类为 `auth_failed`/`unreachable`/`tls_error`；空闲超时（默认 5 分钟）由后台定时清扫回收。
- 目录服务的状态变化走独立事件 `domain:connection`（`domainId`、`state`、`reason`、`code`、`generation`、`at`），不并入 P1 的 `domain:status`（后者是域配置/最近一次测试结果）；事件的 IPC 绑定随 #16 落地。
- 分页游标（`directory.cursor`）绑定建立它的连接代际：连接重建后旧游标失效并返回 `directory.cursor_expired`，由调用方重新发起查询；同一连接上最多保留 8 个游标，空闲 5 分钟回收。

## 4. 目录与包结构

```
TouchAD/
├── cmd/
│   └── touchad/                 # MyGo 应用入口：绑定服务、创建窗口（App.Run 前无副作用）
├── internal/
│   ├── app/                     # 组合根：依赖装配、生命周期（WhenReady 后初始化）
│   ├── ipc/                     # MyGo 绑定的服务（薄适配层）、DTO、错误编码、事件
│   ├── mcpserver/               # MCP Server 适配（P6，尚未建立）
│   ├── service/                 # 业务服务；ipc 与 mcpserver 只调用这一层
│   │   ├── domain/              # 域连接管理（P1）
│   │   ├── credential/          # 凭据管理（P1 基础，P5 完整）
│   │   ├── auditlog/            # 审计查询与哈希链校验（P1）
│   │   ├── security/            # 访问控制状态与专用安全开关：只读/限时写、审批人约束（P1）
│   │   ├── settings/            # 通用设置（键白名单，逐键校验）（P1）
│   │   ├── system/              # 应用信息与健康状态（P1）
│   │   ├── errs/                # 服务层结构化错误，由 ipc 编码为 AppError（P1）
│   │   ├── directory/           # 目录管理（P2）
│   │   ├── asset/               # 资产台账、探测、授权清单（P3）
│   │   ├── remote/              # 远程设备管理（P3/P4）
│   │   ├── deviceconn/          # 设备远程连接配置（#26）
│   │   ├── remoteops/           # 远程管理的应用层门面（#29）
│   │   ├── sshconn/             # SSH 连接器的服务层（#28）
│   │   └── task/                # 任务中心与调度（P5，尚未建立）
│   ├── access/                  # Guard、Actor、动作注册表、Confirmer 接口；RBAC、项目范围、审批（P5）；accesstest/ 供测试用
│   ├── session/                 # 连接池与连接状态机（P2 起）
│   ├── audit/                   # 审计写入与查询、哈希链
│   ├── secret/                  # secret.Bytes、信封加密、KeyStore 接口
│   ├── redact/                  # 日志与错误脱敏
│   ├── dialaddr/                # 协议层拨号入口唯一接受的地址类型
│   ├── remote/                  # 远程管理连接器（SSH、WinRM）共用的最小会话契约（§6.3）
│   ├── store/                   # 仓储接口、事务；storetest/ 是各实现共用的一致性测试套件
│   │   ├── sqlite/              # SQLite 实现与迁移器
│   │   ├── postgres/            # PostgreSQL 实现（P5，尚未建立）
│   │   └── migrations/          # 按方言存放的 SQL 迁移
│   ├── protocol/
│   │   ├── adattr/              # 解码 AD 目录属性（objectSid、objectGUID、FILETIME、userAccountControl 等）
│   │   ├── certpin/             # 服务器证书公钥固定（SPKI SHA-256，§6.1）
│   │   ├── diag/                # 分阶段诊断模型：StageResult、Diagnosis（§6.5）
│   │   ├── netprobe/            # DNS/TCP/TLS 分阶段探测
│   │   ├── ldapx/               # LDAP 连接器（对 go-ldap 的接口封装）
│   │   ├── kerb/                # Kerberos（KDC 发现、TGT、GSSAPI）
│   │   ├── ldif/                # RFC 2849 的 LDIF 解析与写出
│   │   ├── secdesc/             # 自相对安全描述符解析（MS-DTYP §2.4.6）
│   │   ├── svcprobe/            # 判断 WinRM、SSH 在已授权地址上的状态（#25）
│   │   ├── winrm/               # P3：WinRS 客户端；不做 PSRP，见 docs/spikes/winrm-psrp.md
│   │   ├── sshx/                # P3：SSH 连接器的协议层
│   │   └── smbx/                # P4，尚未建立
│   ├── archtest/                # 以测试形式强制 §3 的依赖规则、导入约束、禁用符号与 CSP 基线
│   └── platform/                # 数据目录、钥匙串适配（mygo.Secrets）、原生确认框、导航锁、窗口；主题/语言同步（`UIPrefs`）；锁屏事件（后续）
├── frontend/                    # React + TS 前端工程（Bun workspace 成员）
│   └── src/mygo.ts              # mygo generate 生成并提交
├── resources/                   # 图标等打包资源（尚未建立，随 #49 发布打包添加）
├── design/                      # UI 设计稿（#14）：mockups/ 可交互静态稿、screenshots/ 截图；只作参考，不参与构建与打包
├── deploy/
│   ├── samba-ad/                # 隔离 AD 实验环境（docker compose）
│   ├── ssh-lab/                 # SSH 连接器的隔离靶机（公开测试凭据，仅限实验环境）
│   ├── windows-ci/              # CI winhost job 的 Windows 主机准备脚本（setup-winhost.ps1）
│   └── windows-lab/             # 本机 Windows 域实验环境脚本（QEMU/KVM，P3，#51）
├── docs/
│   ├── design/                  # 设计说明：DESIGN-SYSTEM.md、UI-DESIGN.md（#14）；稿子本身在顶层 design/
│   ├── ipc.md                   # IPC 接口清单（P1 起）
│   ├── mcp-tools.md             # MCP 工具清单（P6，尚未建立）
│   ├── plans/                   # 功能的实施计划与取舍记录
│   └── spikes/                  # 选型与可行性评估记录
├── packaging/                   # Windows 安装包脚本（NSIS：windows/installer.nsh）
├── .github/workflows/
├── mygo.config.ts               # main: ./cmd/touchad，frontendDist: frontend/dist，out: build
├── package.json                 # workspaces: ["frontend"]；脚本 dev/build/generate
├── go.mod                       # module github.com/tzf1003/touchad
└── ARCHITECTURE.md  ROADMAP.md  AGENTS.md  HANDOFF.md  DESIGN.md  README.md  LICENSE  NOTICE
```

## 5. 数据模型

数据库默认 SQLite（WAL，`foreign_keys=ON`），文件位于 `App.Path(PathUserData)/touchad.db`（macOS `~/Library/Application Support/TouchAD`，Windows `%AppData%\TouchAD`；开发版目录独立）。迁移由内置迁移器按方言目录执行（`schema_migrations(version, name, checksum, applied_at)`，校验 checksum 防止已应用迁移被改动）。ID 使用 UUIDv7 文本（便于跨库迁移和排序），时间使用 UTC RFC 3339 文本（SQLite）/ `timestamptz`（PostgreSQL）。

仓储接口定义在 `internal/store`，业务只依赖接口；SQL 避免方言特性（占位符通过 `Rebind` 适配，JSON 列在 SQLite 用 TEXT、PostgreSQL 用 JSONB）。同一套「仓储一致性测试套件」对所有实现运行。

### 5.1 Phase 1 创建的表

| 表 | 作用 | 关键字段 |
|---|---|---|
| `schema_migrations` | 迁移记录 | version, name, checksum, applied_at |
| `settings` | 应用设置（KV） | key, value(json), updated_at |
| `projects` | 项目/演练范围（隔离单元；P1 仅有默认项目，P5 完整启用） | id, name, description, created_at |
| `credentials` | 凭据（仅密文） | id, project_id, name, kind(`password`/`kerberos_keytab`/`ssh_key`…), username, realm, ciphertext, nonce, key_version, created_at, updated_at |
| `domains` | 域连接 | id, project_id, name, dns_name, base_dn, netbios_name, servers(json：`[{host, addr?}]`), port, transport(`ldap`/`ldaps`/`starttls`), use_gc, auth_type(`simple`/`kerberos`), credential_id, realm, kdcs(json), tls_ca_pem, tls_skip_verify, tls_pins(json，#60；迁移 0002), allow_plaintext_bind, read_only, timeout_sec, naming_contexts(json), last_test_at, last_test_status, last_test_error, created_at, updated_at |
| `audit_logs` | 审计日志（只追加） | id, seq（哈希链序号，只增；`Verify` 用它定位断点、发现被删记录）, ts, request_id, phase(`decision`/`outcome`), actor, project_id, action, target_type, target_id, domain_id, result(判定：`allowed`/`denied`；结果：`ok`/`error`/`cancelled`), risk, detail(json，已脱敏), prev_hash, hash |

`credentials.ciphertext` 只存信封加密后的密文；`domains.transport=ldap`（明文）只有在 `allow_plaintext_bind` 为真时才能用于带凭据的绑定（§6.2）；`audit_logs` 每个受 Guard 保护的动作有判定与结果两条记录，以 `request_id` 关联（§8.3）；`audit_logs` 以哈希链（`hash = SHA256(prev_hash ‖ 规范化记录)`）使篡改可被发现（本机只能做到「可检测」，不能「不可篡改」，见 §8.1）。

### 5.2 后续 Phase 新增的表（预留设计，以各 issue 的迁移为准）

| 表 | Phase | 说明 |
|---|---|---|
| `saved_queries` | P2 | 保存的 LDAP 查询 |
| `assets`、`asset_tags`、`asset_probes`、`asset_favorites` | P3 | 台账；区分 LDAP 计算机对象（`source=ldap`）与实测在线状态（`probes`） |
|   └ #24 已实现（迁移 `0004_assets.sql`） | P3 | 全部带 `project_id`。`assets`：来源 `source`（ldap/manual）、目录对象维度（`dir_state` present/deleted/空串（手工设备）、`dir_deleted_at`、`dir_when_changed`、`dir_usn`、`dir_synced_at`、`object_guid`、`dn`、`sid`）与台账字段（hostname、fqdn、ip、ou、os、`last_logon`、`note`）、每个字段的来源与更新时间 `field_meta`（ldap/manual/probe）、`authorization`（#26 接入，默认 `unauthorized`，`CHECK` 限定为 `unauthorized`/`authorized`）；`(project_id, domain_id, object_guid)` 部分唯一索引。`asset_tags`（NOCASE 唯一）、`asset_favorites`（按项目保存，非每操作者；单操作者阶段够用，多操作者时需迁移，登记在 #39）、`asset_probes`（追加式；在线维度只读它，#25 写入）。**额外**：`asset_sync_state`（每域增量同步水位：搜索前读取的 rootDSE `highestCommittedUSN`、DC 身份 `invocation_id`（rootDSE `dsServiceName` → nTDSDSA 的 `invocationId`；身份变化时全量同步并重置水位）、配置主机名 `server`（仅展示）、最近全量/同步时间与结果）。对象从目录消失只把 `dir_state` 置为 deleted，资产与标签/备注/收藏保留；域被删除后资产保留为「孤儿」（`domain_id` 置空，`domain_name` 留存，目录状态不再更新）；同名域（DNS 名相同）重新加入后首次同步先核对域 SID，一致才按 `objectGUID` 认领这些孤儿（重新绑定 `domain_id`、授权状态重置为未授权，#26 登记），不产生重复；SID 不一致或无法核对则不认领 |
| `host_scopes`、`domain_scopes` | P3 / P5 | 设备、域授权白名单 |
| `ssh_known_hosts` | P3 | SSH 主机密钥固定 |
| `remote_sessions`、`command_history` | P3/P4 | 终端会话与历史。#29 未建这两张表：会话与历史只在内存里（页面卸载或进程退出即丢失），不跨重启保存 |
| `tasks`、`task_targets`、`task_runs`、`task_output_chunks`、`task_approvals` | P5 | 任务中心 |
| `operators`、`roles`、`role_bindings` | P5 | 操作者与 RBAC |
| `mcp_clients`、`mcp_tokens`、`mcp_proposals` | P6 | MCP 访问令牌（存哈希）、提案 |

业务表均带 `project_id`，使「项目/演练范围隔离」成为数据层约束而非 UI 约定。

## 6. 协议连接层

协议层只暴露**窄接口**，业务层与测试都针对接口编程；不读写数据库，不做授权判断，只返回数据与带阶段的结构化错误。

### 6.1 LDAP（Phase 1 连接与识别，Phase 2 目录操作）

```go
package ldapx

type Transport string // "ldap" | "ldaps" | "starttls"

type Endpoint struct {
    Host      string        // 服务器名（FQDN）：用于 TLS SNI/证书校验与 Kerberos SPN
    Addr      string        // 可选：实际拨号地址 "ip:port"；为空时解析 Host 并使用 Port
    Port      int           // 389/636；全局编录 3268/3269
    Transport Transport
    TLS       TLSOptions    // CA PEM、证书固定（SPKI SHA-256，P2）、是否跳过校验（高风险，写审计）
    AllowPlaintextBind bool // 仅 Transport=ldap 有意义；默认 false：拒绝在明文连接上发送任何凭据（§6.2）
    Timeout   time.Duration
}

type Auth struct {           // 凭据明文只在内存、用完清零
    Kind     AuthKind       // Anonymous（仅读 RootDSE）| Simple | Kerberos；没有 NTLM，没有「哈希」类凭据
    Username string         // DN / UPN / sAMAccountName
    Password secret.Bytes
    Realm    string         // Kerberos
    KDCs     []string       // 可选：显式 KDC（"host:port"）；为空时走 DNS SRV
}

type Conn interface {        // 目录操作的最小接口，P2 扩展（分页搜索、增删改、移动）
    RootDSE(ctx context.Context) (RootDSE, error)
    Search(ctx context.Context, req SearchRequest) (SearchResult, error)
    Close() error
}

type Dialer interface {
    Dial(ctx context.Context, ep Endpoint, auth Auth, report func(StageResult)) (Conn, error)
}
```

- `Host` 与 `Addr` 分离：名称用于身份（SNI、证书、SPN），地址用于拨号。日常使用只填 `Host`；`Addr` 用于 DNS 不可用的场景，也让实验环境可以映射到回环高位端口而不依赖本机 DNS。
- 连接器按阶段上报结果：`dns → tcp → tls → kerberos → bind → rootdse`（见 §6.5）。
- RootDSE 自动识别：`defaultNamingContext`（Base DN）、`rootDomainNamingContext`、`configurationNamingContext`、`schemaNamingContext`、`namingContexts`、`dnsHostName`、`ldapServiceName`、`domainFunctionality`/`forestFunctionality`/`domainControllerFunctionality`、`supportedLDAPVersion`、`supportedControl`、`supportedSASLMechanisms`、`isGlobalCatalogReady`；由 `defaultNamingContext` 推导域 DNS 名（`DC=a,DC=b` → `a.b`）。
- 「目录结构」识别：P1 记录全部命名上下文，并对默认命名上下文做一层 `one-level` 搜索列出顶层容器/OU（需已认证；失败不影响连接结论）；NetBIOS 名通过 Configuration 分区的 `CN=Partitions` 查询。完整目录树在 P2。
- 全局编录（GC）：端口 3268（LDAP）/3269（LDAPS），`use_gc=true` 时默认端口切换；GC 为只读的林级部分副本，界面上标明。
- 修改密码（P2，#18）：AD 只接受在加密连接上写 `unicodePwd`（值是带双引号的口令的 UTF-16LE 编码），不支持 RFC 3062 `PasswordModify` 扩展操作。因此重置/修改密码**只在 LDAPS/StartTLS 连接上允许**：`ldapx` 在非 TLS 连接上拒绝任何涉及 `unicodePwd` 的修改，Guard 同样拒绝并提示改用 LDAPS/StartTLS；即使该域开启了「允许明文绑定」也不例外。管理员重置用 `Replace`；用户改自己的密码用同一请求内的 `Delete`（旧值）+ `Add`（新值）。口令只以 `secret.Bytes` 传递，不进审计与日志。当前只认 TLS（LDAPS/StartTLS）为「加密连接」，不认 SASL sign/seal 封装，比 AD 的要求更严。
- **凡写口令类属性一律两级原生确认**（负责人决定，#87 起 LDIF，#94 推广到单账号）：单账号改密/重置口令（`ResetPassword`/`ChangePassword`）、新建用户带初始口令（`CreateUser`：`unicodePwd` 与最终 `userAccountControl` 与新建对象在**同一次 Add** 里写入，两级都通过、写前重判 Guard 之后才发出，所以任一级取消账号也不会被建出来）、计算机账号口令（只能经 `ResetPassword`）、LDIF 导入里的口令类属性，全部经 `Guard` 的 `Request.Reconfirm`：第一级是该动作原本的高风险确认，第二级强调「不可撤销」并再次列出对象与属性名（单账号的第二级文案由 `internal/service/directory` 的 `accountPasswordReconfirm` 后端生成，中英双语）；任一级取消即零写入；两级之间切回只读或写模式到期，`Guard` 复核后拒绝写入（写模式到期的错误码为 `access.write_expired`、文案「写模式已到期，已自动回到只读」，界面有对应文案；不写成「全局只读」）；审计判定记 `confirm_levels=2`。没有「只确认一次」的口令写入路径。
- LDIF 导入写口令类属性（P2，#87）：负责人决定允许，但每条含口令类属性的记录一律高风险，**不并入**整批的那一次确认，而是经 `Guard` 的 `Request.Reconfirm` 追加两级原生确认（第一级整批与对象、属性名，第二级再确认「不可撤销」，确认框标题带「(n/m)」；任一级取消即拒绝，审计判定记 `confirm_levels=2`；确认框只列对象 DN 与属性名）。账号原带 `PASSWD_NOTREQD` 时导入重置口令不隐式改 `userAccountControl`，但确认框逐个列出这些账号并提示「该账号允许空口令，重置后仍保留此标志」，同一条提示写入审计。口令约束与上面一致且共用同一批函数：仅 LDAPS/StartTLS；`unicodePwd` 的值必须是 `encodeUnicodePwd` 接受的集合（带引号 UTF-16LE、非空、≤256 字符、无 NUL）；只能写在用户/计算机账号上；同一条记录不能同时设 `PASSWD_NOTREQD`（#79 同款：设了口令就不留「允许空口令」）；清除 `userPassword`（delete/空值替换）同样按口令属性处理。`supplementalCredentials`、`dBCSPwd`、`ntPwdHistory`、`lmPwdHistory`、`pek*`、`msDS-ManagedPassword`、`initialAuth*`/`trustAuth*`、`currentValue`/`priorValue`、`msDS-KeyCredentialLink`、`msTPM-OwnerInformation`、`msFVE-KeyPackage`、`msDS-ManagedPasswordId`/`PreviousId`、`msPKI-CredentialRoamingTokens` 等由目录派生或保管的材料，以及 `msLAPS-Encrypted*`（`msLAPS-EncryptedPassword`/`…PasswordHistory`/`…DSRMPassword`/`…DSRMPasswordHistory`，#93：Windows LAPS 客户端用 DPAPI-NG 加密生成的密文，手写值会让 LAPS 解密与恢复失效，导入没有合法场景，默认拒绝并提示改用目标机器上的 `Reset-LapsPassword`，错误码 `directory.laps_encrypted_attribute`；明文的 `msLAPS-Password`、`ms-Mcs-AdmPwd` 仍按口令类属性走两级确认）（先按 AttrBase 规范化再比对，`;binary`/OID 写法同样认）不能直接写，预览即判无效。放行只发生在带批次授权的导入 context 内，通用属性编辑仍一律拒绝口令类属性。口令值不进预览、确认框、审计、日志与错误；解析出的值与请求副本在用后尽力清零（`secret.WipeString`，Go 的字符串不可变，解析器行缓冲与 go-ldap 的报文缓冲里的残留副本无法保证清除）。
- 启用账户与 `PASSWD_NOTREQD`（P2，#18）：目录默认给 LDAP 新建的用户 `userAccountControl=546`（`ACCOUNTDISABLE | PASSWD_NOTREQD | NORMAL_ACCOUNT`），只清 `ACCOUNTDISABLE` 会得到可用空口令登录的启用账户。因此类型化的 `SetEnabled(true)` 对用户与计算机：`pwdLastSet` 为 0/缺失且带 `PASSWD_NOTREQD` 时拒绝（`directory.password_required`，提示先重置口令）；有口令时在同一次写入里清除 `PASSWD_NOTREQD`。`CreateUser` 带初始口令时，新建、`unicodePwd` 与最终 `userAccountControl`（512 启用 / 514 禁用，不带该位）在同一次 Add 里写入；不设口令则一次低风险 Add、保持禁用。通用属性编辑器把仍带 `PASSWD_NOTREQD` 的账户从禁用改为启用时，确认框的风险说明里会点出这一点。

**服务器证书校验与证书固定（pin）。** 负责人已决定支持按证书指纹固定域控证书。已在 #60 实现（`internal/protocol/certpin` 提供 SPKI 计算与校验，`ldapx` 在 LDAPS/StartTLS 上套用，`service/domain` 提供 `PinCertificate`/`UnpinCertificate`）；此前只有「导入 CA」与「跳过校验」。

- **固定什么**：叶证书 SubjectPublicKeyInfo 的 SHA-256（SPKI pin，形式同 RFC 7469），不是整张证书的指纹，也不固定 CA。理由：域控证书常由自动注册按期换发，同一把密钥换发的新证书不必重新固定；换了密钥才需要操作员重新核对，这与 SSH 主机密钥固定（§6.3）是同一个模型。固定 CA 等价于「导入 CA」，已经有了。界面同时显示整张证书的 SHA-256 与 SHA-1 指纹，只用于和 Windows 证书管理器里看到的指纹带外核对，不参与判定。
- **粒度与存储**：按服务器固定（`servers[].host`），不是按域，因为每台域控各有证书。`domains.tls_pins` 的每一项是 `{host, spki_sha256, cert_sha256, subject, issuer, not_before, not_after, pinned_at}`。每台最多两个 pin（当前 + 备用），供计划内换密钥时先加后删。
- **适用范围**：pin 跟着 host 走，不分端口，也不分域：同一 host 在多个已保存域里出现时，`Test`、`TestDraft`、`Discover`，以及目录读取用的 `Open`（P2，#15）都使用所有已保存域里该 host 的 pin（范围一致，不会因为从哪个入口连接而绕过 pin）。连接池里的目录连接按「连接设置 + 凭据 + 该主机 pin 集合」的指纹复用：pin 变化（包括同主机其他域改的）会让旧连接作废，正在拨号的连接若在拨号期间遇到回收也不放回池，而是重新拨号；`Open` 成功后自动刷新同钥换发的记录不改变这个指纹，不会造成多余的重连；同钥换发的记录刷新落在持有该 pin 的域上。host 按「字面值」匹配，规范化只做去首尾空白、去掉末尾的点（FQDN 写法）、统一小写；短名、FQDN 与 IP 是不同写法，不会互相识别（无法可靠判断它们是否指向同一台服务器，猜错等于放过 pin），所以把 host 改写成另一种形式会被当作新主机、不继承 pin，并按未固定的主机处理（开着「跳过校验」并带已保存凭据时走高风险确认）；已固定的 host 不能从域的服务器列表里移除或改名，须先移除固定。pin 的所有写入（设置、替换、移除、刷新）都对最新状态做比较并交换（CAS）：原生确认期间或刷新期间被别处改动时重读重试，已被移除的 pin 不会被旧快照写回。同一台域控的 LDAPS（636）、全局编录的 LDAPS（3269）、389 与 3268 上的 StartTLS 出示的是同一张服务器证书，共用该 host 的 pin 集合，不按端口各存一份。pin 只在有 TLS 握手的连接上起作用：在显式开启「允许明文绑定」的域上走明文 389/3268（包括其上的 Kerberos/GSSAPI 绑定）没有 TLS，pin 不适用，也不能当作这类连接的保护，它们仍按 §6.2 的规则处理（默认拒绝，开启后每次绑定标记高风险）。到 KDC（88）的 Kerberos 交换本身不走 TLS，同样与 pin 无关。
- **首次固定是 TOFU（首次使用即信任）**：`PinCertificate` 取指纹的那次握手本身可能已经被中间人截获，pin 只能保证「之后一直是同一把公钥」，不能证明第一次看到的就是真域控。因此原生确认框的正文必须写明：请把这里显示的指纹与域控上看到的指纹（Windows 证书管理器，或 `certutil -store My`）带外核对，一致后再确认；不能只列出指纹让操作员点确认。替换 pin 时同样提示。审计记录固定时的指纹，事后可以复核。
- **校验顺序**（LDAPS 与 StartTLS 相同；`TLSOptions` 携带该 host 的 pin 集合）：
  1. 该 host 有 pin → **只**按 pin 判定。对端叶证书的 SPKI SHA-256 命中任一 pin 即通过，不再要求链到受信根，也不校验主机名与有效期（固定的就是这把公钥）；不命中即失败，错误码 `ldap.tls.pin_mismatch`。
  2. 没有 pin 且 `tls_skip_verify` 开启 → 不校验（高风险开关，界面持续警示）。
  3. 否则 → 系统信任库 + `tls_ca_pem`，校验主机名与有效期。
- **pin 校验失败绝不回退**：不回退到 CA 链校验，不回退到跳过校验（即使该域开着 `tls_skip_verify`，有 pin 的服务器也只认 pin），也不改用明文。握手失败后不进入绑定阶段，不发送任何凭据。这种情况下诊断卡不给出「跳过校验」的建议。
- **设置、替换、移除都是高风险动作**（Action `domain.tls_pin`，原生确认框 + 两段式审计，审计记录新旧指纹）。指纹不取自页面：`DomainService.PinCertificate(id, host, mode)` 由 Go 侧重新握手取得对端证书（这次握手不发送凭据），在原生确认框里展示主机、证书主题、颁发者、有效期、SPKI SHA-256 与证书指纹，操作员核对后才写入；确认框正文带带外核对与 TOFU 提示，中英文双语（平台层不知道界面语言，两种语言同时给出）。`DomainService.Update` 与 `SettingsService.Set` 都写不了 pin。新建域连接时要固定证书，先保存连接，再走同一个方法。
- **证书轮换时的提示**：
  - 同一把密钥换发新证书：pin 仍然命中，连接正常。记录的证书信息（主题、有效期、证书指纹）自动刷新并写一条审计，域详情显示「证书已换发，公钥未变」。
  - 换了密钥：连接失败，状态进入 `tls_error`（§3.3）。诊断卡并排显示已固定的指纹与固定时间、对端现在出示的证书（主题、颁发者、有效期、两种指纹），说明「可能是证书正常轮换，也可能是有人在中间」。出路只有两条：带外核对后「替换 pin」（高风险，同上），或「导入 CA」。从不自动接受新证书，也没有「本次忽略」。
  - 已固定的证书距到期不足 30 天或已过期：域详情与 Overview 给出提示。到期本身不让 pin 失效，但意味着域控很快会换证书，可能连密钥一起换。计划内换密钥时，先把新证书的 pin 加为备用，再移除旧的。
- WinRM over HTTPS（5986，#27）复用同一套 `TLSOptions` 与校验顺序。

### 6.2 Kerberos 与「传输 × 认证」支持矩阵

- KDC 发现：优先用户填写的 KDC；否则 DNS SRV `_kerberos._tcp.<realm>`（`_kerberos._udp` 兜底）。
- 认证：gokrb5 以操作员输入的口令（后续 keytab）取得 TGT，再经 SASL `GSSAPI` 绑定 LDAP（发起方是我们自己的 `kerb.Initiator`，见下）；SPN 为 `ldap/<Endpoint.Host>`，因此 **Kerberos 要求 `Host` 是域控的 FQDN**（只填 IP 时诊断会说明原因）。krb5 配置在内存中构造，不读写系统 `krb5.conf`。
- 时钟偏差、`KDC_ERR_PREAUTH_FAILED`、`KDC_ERR_C_PRINCIPAL_UNKNOWN`、`KDC_ERR_S_PRINCIPAL_UNKNOWN`、`KRB_AP_ERR_SKEW` 等映射为可读诊断。
- 不读取、不导出系统已有的 Kerberos 票据缓存（不触碰用户其他会话的凭据）。

**`kerb.Initiator`（#21）：TouchAD 自己的 GSSAPI 发起方**，实现 go-ldap 的 `GSSAPIClient` 接口，取代 go-ldap 自带的 `gssapi.Client` 与 #69 的 `mutualGSSClient` 包装。它做三件事：

1. **AP-REQ 带 `mutual-required`**（Windows Server 2022 要求；原 `mutualGSSClient` 的职责）。
2. **TLS channel binding（`tls-server-end-point`，RFC 5929）。** LDAPS 与 StartTLS 上，取握手后服务器**叶证书**，算 `"tls-server-end-point:" + hash(证书 DER)`（哈希取证书签名算法所用的那个，MD5/SHA-1 升为 SHA-256），再按 RFC 4121 §4.1.1.2 算 `Bnd = MD5(五个小端 uint32{0,0,0,0,len} ‖ 应用数据)`，放进 AP-REQ 认证器的 GSS 校验和。纯 Go（gokrb5），全平台，无 cgo。**取不到通道绑定（叶证书签名算法没有哈希，如 Ed25519；或 TLS 会话没有对端证书）即失败**（`ldap.kerberos.channel_binding_unavailable`），不回退成「不带通道绑定」——静默降级会让「域控要求通道绑定」的失败变成不可见的安全差异。始终发送通道绑定是安全的：域控 `LdapEnforceChannelBinding=0` 时忽略它。明文连接（仅在显式允许明文绑定时才会走到 Kerberos）没有 TLS 证书，不带通道绑定。
3. **校验 AP-REP**（RFC 4120 §3.2.5）：服务器的应答必须能用服务票据的会话密钥解开，且其中的 `ctime`/`cusec` 与我们发出的认证器一致；没有应答、解不开、或不一致都使绑定失败（`ldap.kerberos.ap_rep_invalid`），并且不会进入 SASL 最后一步；最后一步里服务器 wrap 令牌的完整性校验失败同样归为 `ap_rep_invalid`（服务器没能证明持有会话密钥）。go-ldap 与 gokrb5 的 `Client` 只解密 AP-REP、不比对（#51 实测时已记录），此前 TLS 上的 Kerberos 对服务端的身份证明实际只靠 TLS 证书校验；现在 Kerberos 层面的双向认证是有效的，两层互为补充。

go-ldap v3 的能力边界（对照 v3 源码）：

- **没有 SASL 安全层。** `NegotiateSaslAuth` 固定协商「无安全层」（`bind.go` 注释：`SASL security layers are not supported currently`）。我们的 `Initiator` 同样只协商无安全层。
- **NTLM。** `NTLMBind` 没有 channel binding，也没有签名/封装；另有以 NT 哈希认证的 `NTLMBindWithHash`（禁用，见规则 4）。

**Windows SSPI（`AuthKerberosSSPI`，#21，协议层已实现、未接入界面）。** Windows 加域机上，`ldapx` 可以用当前登录用户的凭据经 SSPI 做 Kerberos：`gssapi.NewSSPIClientWithChannelBinding(叶证书)`，由 SSPI 自己完成 AP-REQ/AP-REP 校验与通道绑定，选「无安全层」。取不到通道绑定（叶证书的签名算法没有哈希，如 Ed25519）时先于 SSPI 调用失败为 `ldap.kerberos.channel_binding_unavailable`，不与 SSPI 自身的 `sspi_failed` 混淆；凭据句柄随 `DeleteSecContext` 一并释放，每次 Dial 不泄漏。限制：只能用**当前登录用户**的凭据，不能用操作员在 TouchAD 里保存的其他账号；仅 Windows 构建可用，其他平台返回 `ldap.kerberos.sspi_unsupported`；同样遵守明文拒绝规则（规则 1）。尚未接入域服务、存储与界面（需要放宽 `domains.auth_type` 的 CHECK、做 Windows 专属的界面项、并明确 Guard/审计里「操作员身份」与「当前登录用户」的关系），见 §14 待决项。

支持矩阵：

| 传输 | 简单绑定 | Kerberos（gokrb5：输入的账号口令） | Kerberos（Windows SSPI：当前登录用户） | NTLM |
|---|---|---|---|---|
| LDAPS（636/3269） | ✅ 推荐默认 | ✅ 带 `tls-server-end-point` 通道绑定与 AP-REP 校验（#21）；Samba 实测通过，Windows `LdapEnforceChannelBinding=2` 待实机验证 | 协议层已实现（#21，Windows 构建），带 channel binding；仅限加域的 Windows 上的当前用户；未接入界面，待实机验证 | ❌ 不支持 |
| StartTLS（389/3268） | ✅ | ✅ 同上 | 同上 | ❌ 不支持 |
| 明文 LDAP（389/3268） | ⛔ 默认拒绝；仅在该域显式开启「允许明文绑定」后可用（高风险） | ⛔ 默认拒绝；显式开启后可用，但没有签名/封装（#21 结论：不做，见下），域控要求 LDAP 签名时失败（`strongAuthRequired`，结果码 8；Samba AD 与 Windows Server 2025 新部署默认如此） | 同左 | ❌ 不支持 |

规则：

1. **明文连接上默认不发送任何凭据。** `transport=ldap` 且未开启 `allow_plaintext_bind` 时，`ldapx` 在发出绑定请求之前就返回 `ldap.bind.plaintext_refused`（`bind` 阶段失败），服务层在 Guard 也拒绝，诊断提示改用 LDAPS/StartTLS。原因：简单绑定会把域口令原文发到网络上；Kerberos 不泄露口令，但会话没有完整性与机密性保护，目录读写内容可被窃听或篡改。两层都拒绝，是为了让绕过服务层直接使用 `ldapx` 的代码同样安全。匿名读取 RootDSE（`Discover`）不携带凭据，不受此限制。
2. **StartTLS 失败不回退。** StartTLS 升级失败时连接终止，绝不在未加密的连接上继续绑定。
3. **「允许明文绑定」是显式的高风险开关，与 `tls_skip_verify` 同级。** 按域连接设置（`domains.allow_plaintext_bind`），开启需经 Guard 与原生确认框并写审计（§3.1），界面在该域的所有页面持续警示，每次明文绑定的审计记录标记 `risk=high`。保留它的理由：没有部署证书的域控不提供 LDAPS/StartTLS，而 #21 的结论是不在明文 389 上做 SASL 签名/封装，所以这是连接「要求签名」之外的、没有证书的域控的唯一办法。开启后界面建议优先选 Kerberos（口令不上网）。
4. **不支持用 NTLM 绑定 LDAP。** go-ldap 的 NTLM 没有 channel binding 与签名/封装，在 TLS 上不比简单绑定多任何能力，且微软正在逐步停用 NTLM。**禁止调用 `NTLMBindWithHash`**，也禁止任何以 NT 哈希或票据代替口令的认证方式：那是 pass-the-hash，属于 §1 的非目标。凭据类型里没有「哈希」；CI 的禁用符号检查包含 `NTLMBindWithHash`（#12）。

处理（#21 的三项结论）：

| 项 | 结论 | 理由 |
|---|---|---|
| gokrb5 路径的 channel binding（覆盖非加域 Windows 与 macOS） | **做**（已实现） | 纯 Go：自己构造 AP-REQ 并在认证器校验和里放 `Bnd`，见上。唯一依赖是 gokrb5 的 `types.NewAuthenticator` 与 `messages.NewAPReq`，没有 fork。 |
| Windows 加域机的 SSPI + channel binding | **做协议层，界面待决**（已实现 `AuthKerberosSSPI`） | go-ldap 已带 `SSPIClient`，几乎零成本；但只能用当前登录用户，且接入界面涉及迁移与身份语义（§14）。 |
| AP-REP 校验 | **做**（已实现） | 见上，是双向认证的必要部分。 |
| 明文 389 的 SASL 签名/封装 | **不做**，规则 1 与规则 3 不变 | 见下。 |

**明文 389 签名/封装：为什么不做。** 技术上，原先文档里「必须 fork go-ldap」的说法不准确：`goldap.NewConn(net.Conn, isTLS)` 接受任意 `net.Conn`，可以在绑定成功后用一个包装连接按 RFC 4121 对 LDAP 报文做 wrap/unwrap，不 fork 也能做（签名可复用 gokrb5 的 `WrapToken`，封装需要自己实现 RFC 4121 §4.2.4 的加密与 RRC 处理，gokrb5 没有现成实现）。不做的理由是取舍而不是做不到：

- 这是**自己写的、安全关键的传输层密码学**，要覆盖 RC4-HMAC、AES128/256 三种 etype、序号、分片与重放，且只在没有证书的域控上才用得上，测试面（Samba `ldap server require strong auth = yes`、Windows `LDAPServerIntegrity=2` 的实机组合）远大于收益；
- 默认拒绝明文凭据的规则（规则 1）不能因此放宽：即使支持了签名/封装，也只保护 Kerberos 路径，简单绑定仍然会把口令原文发出去，「明文上不发凭据」仍要保留；
- 替代办法更安全也更简单：给域控签发服务器证书（AD CS 或任何内部 CA）后，LDAPS/StartTLS 即可用；这也是微软对 LDAP 签名/通道绑定加固的方向。

因此：对要求签名的无证书域控，诊断会明确提示「改用 LDAPS/StartTLS、先给域控签发证书、不要为此放宽域控的 LDAP 签名要求」（`ldap.bind.strong_auth_required`）；对通道绑定被拒，诊断指出我们已发送通道绑定、多半是 TLS 被中间设备终止（`ldap.bind.channel_binding`）。是否在将来为「没有证书且不能放宽签名要求」的域启用签名/封装，是产品决定（§14 待决项）。

实验环境提供「严格（`ldap server require strong auth = allow_sasl_over_tls`）」与「宽松（`= no`）」两种配置以覆盖两类域控行为（#11）。不用 Samba 默认值 `yes` 作为「严格」：它在 TLS 上也拒绝未签名的 GSSAPI，而我们没有 SASL 签名/封装，会让 TLS 上的 Kerberos 无法测试；`allow_sasl_over_tls` 的行为（明文上拒绝简单绑定与未签名 SASL、TLS 上接受）最接近 Windows「要求签名」+ LDAPS 的现实。该选择已在真实 Windows 域控上对照复测，结论见下节。**Samba 4.19 不校验 Kerberos 的通道绑定**（实测：正确、错误、没有通道绑定的 `Bnd` 都被接受），所以靶场只能证明「带上 `Bnd` 与 AP-REP 校验不破坏绑定」，通道绑定本身是否被域控接受只能在 Windows 域控上验证，见下节「待实机验证」。

**Windows Server 2022 域控实测（`deploy/windows-lab`，#51；build 20348.169，`-tags winlab`）。** 三种域控策略下 `internal/protocol/ldapx/winlab_test.go` 全部通过，结论如下：

| 域控策略（`NTDS\Parameters`） | TLS 上的简单绑定 | TLS 上的 Kerberos（gokrb5） | 明文 389 上的简单绑定（已显式允许） | 明文 389 上的 Kerberos（已显式允许） |
|---|---|---|---|---|
| `default`（`LDAPServerIntegrity` 未设，`LdapEnforceChannelBinding` 未设） | ✅ | ✅（LDAPS 636、StartTLS 389、GC 3269 / 3268+StartTLS） | **域控接受**——只有客户端的默认拒绝（规则 1）挡住它，所以该规则不能依赖服务器拒绝 | ✅ 域控接受（无签名/封装） |
| `sign`（`LDAPServerIntegrity=2`） | ✅ | ✅（不受影响） | ⛔ 结果码 8，`DSID-0C090254`（`strongerAuthRequired`） | ⛔ 结果码 8 |
| `strict`（再加 `LdapEnforceChannelBinding=2`） | ✅ | #51 实测（无通道绑定）：⛔ 结果码 49 + `80090346`；**#21 之后（带通道绑定）：待实机验证，期望 ✅** | ⛔ 结果码 8 | ⛔ 结果码 8 |

- **`allow_sasl_over_tls` 与真实 Windows 的对应**：Windows「要求签名」+ LDAPS 的行为就是「明文拒绝、TLS 放行」，Samba 的 `allow_sasl_over_tls` 是合适的替身（`sign` 行与 Samba strict 行为一致）。真实 Windows 在 TLS 上还拒绝 SASL 签名/封装：MIT `ldapsearch -Y GSSAPI -ZZ` 默认会协商安全层，认证成功后域控立即断开连接；go-ldap 固定协商「无安全层」，恰好是 Windows 在 TLS 上唯一接受的形态，所以**无需 SASL 安全层，TLS 上的 Kerberos 就能工作**。需要明确的边界：这条路径上的完整性与机密性**完全依赖 TLS**；#51 实测当时 go-ldap 的 GSSAPI 只解密 AP-REP、不比对其中的 ctime/cusec 与 AP-REQ 是否一致，Kerberos 本身不额外提供对服务端的冒充防护，服务端身份只靠 TLS 证书校验（含证书固定）；#21 起由 `kerb.Initiator` 补上这一步，两层互为补充。
- **channel binding**：#51 实测时 gokrb5 路径不带通道绑定，`LdapEnforceChannelBinding=2` 下必然失败（`80090346`，结果码 49）；`=1`（支持时要求）当时未测。#21 起带通道绑定，两种设置都**待实机验证**（`TestWinlabKerberosOverTLS` 已改为 strict 下期望成功，winlab 重建后实跑并回填本表）。分类器原先先按结果码 49 返回「口令错误」，**永远到不了** `80090346` 分支，实测发现后改为先检查 `80090346`，并有单测与 winlab 用例守护。
- **go-ldap GSSAPI 与 Windows 不兼容的缺陷（已在 `ldapx` 绕开）**：go-ldap v3.4.15 `gssapi.Client.InitSecContext` 在 GSS 标志里设了 Mutual，却用空的 AP 选项发出 AP-REQ（`mutual-required` 位没置）；Windows 域控把它判为非法参数，返回结果码 49 `80090308 ... data 57`（DC 安全日志 4625，状态 `0xC000000D`），**所有传输与策略下都失败**（Samba 能容忍，所以 Phase 1 的 Samba 集成测试没发现）。#51 用 `mutualGSSClient` 包一层加 `APOptionMutualRequired`；#21 起该包装由 `kerb.Initiator` 取代（它自己构造 AP-REQ 并默认置位）。Windows 实测（#51）LDAPS/StartTLS/GC 与 Samba 靶场均通过；`Initiator` 在 Windows 上的复测**待实机验证**。上游 go-ldap#536 已评论建议默认开启并校验 AP-REP。
- 在 `LdapEnforceChannelBinding=2` 的域，#21 之后 Kerberos 应当直接可用；若仍被 `80090346` 拒绝，先排查 TLS 是否被中间设备终止，再核对 `Bnd` 计算（单测覆盖了 RFC 4121 的结构）。
- **#21 待实机验证清单**（winlab 环境被清掉、未重建，本 PR 未实测）：① `strict`/`default`/`sign` 三策略下 LDAPS、StartTLS、GC 上的 Kerberos（`TestWinlabKerberosOverTLS`）；② `LdapEnforceChannelBinding=1`；③ `AuthKerberosSSPI` 在加域 Windows 成员机上对 `strict` 域控的绑定；④ Windows 域控对错误 `Bnd` 的拒绝（`80090346`）。

### 6.3 WinRM（WinRS）、SSH、SMB（Phase 3/4）

- `remote.Session` 统一接口：`Exec`（一次性命令/脚本，结构化结果）、`Shell`（交互式，对接 xterm.js）、`Upload/Download`。
- WinRM：HTTP 5985 / HTTPS 5986；认证 Negotiate/Kerberos/NTLM、Basic（仅 HTTPS），**使用该设备原有的认证与权限**；一律以口令原文或票据交换认证，不接受哈希。
- PSRP（#23 spike 结论，**已由负责人确认（2026-12-01，#23）**，详见 `docs/spikes/winrm-psrp.md`）：Phase 3/4 **不实现 PSRP**，以 WinRS + `powershell -EncodedCommand` 输出 JSON（`ConvertTo-Json`）满足「执行与结构化查询」；进程/服务/事件日志等一律取回 JSON，不解析文本。交互式终端走 OpenSSH（ConPTY）；WinRS 只提供无 PTY 的行式 shell，界面需如实标注。备选（未选，留作将来需要「运行空间/对象流」时的路径）：自研最小子集，以 `go-psrpcore`（MIT、sans-IO）为协议核心、复用自有传输层，粗估 +3~4 人周、#27/#29 各 +1 周（估算依据见 spike §1）。现有的 `smnsjas/go-psrp` 不采用：开箱不能编译、5985 上 NTLM 不封装、无 TLS 固定与内存 krb5 钩子。
- WinRM 传输层自有（#27）：自有传输的理由（**不是「Kerberos 对真实 AD 不可用」**——普通域账号经 masterzen Kerberos 认证/执行/流式均通过）：① Kerberos 路径不解密被封装的 `OperationTimeout` Fault（HTTP 500），正常的 Receive 超时会杀掉命令；② 同一客户端的请求被互斥锁串行化，取消/stdin 要等当前长轮询（取消延迟≈`OperationTimeout`；影响控制消息延迟，不影响吞吐）；③ krb5 配置只能是文件路径；④ 没有 TLS/通道绑定扩展点，不能接 `kerb.Initiator`。另有一类账号失败：写死的 `AssumePreAuthentication(true)` 对 AES 盐非默认的账号（如内置 `Administrator`，盐 `WLDC1Administrator`）报 `KDC_ERR_PREAUTH_FAILED`（根因已在 winlab 查清，见 spike §3.2）。NTLM 封装用 `go-ntlmssp`，Kerberos 封装用 `gokrb5` + `kerb.Initiator`（GSS Wrap/Unwrap），HTTPS 复用 §6.1 的 `TLSOptions`/`certpin`；创建 shell 用宽松超时、Receive 用短超时（冷启动首次 WinRS 实测 13–26s，连接超时按 ≥60s 设计）。取消必须实际杀掉远端进程（用独立会话核对）。
- SSH（#28）：`protocol/sshx`（`x/crypto/ssh`）只管协议——分阶段 `dns/tcp/handshake/hostkey/auth`、口令与私钥认证、PTY/窗口调整、keepalive、取消先 SIGTERM 再强制关闭；`remote.Session`/`Shell` 契约在 `internal/remote`（不依赖业务/存储，WinRM 复用）。**主机密钥只在校验回调返回成功后才发送凭据**，不提供「跳过校验」开关。服务层 `service/sshconn` 负责：`Guard`（`remote.ssh_connect`，`ActionSpec.Remote`；范围检查 `AuthorizeDial` 给出的地址是唯一可拨号的地址，#26）→ 解析凭据 → 主机密钥 TOFU。首次遇到的主机密钥经 `Confirmer` 原生确认框展示 SHA256 指纹（与 OpenSSH 一致）和带外核对提示，确认后写入 `ssh_known_hosts`（按项目、`host:port` 唯一，一个主机一把固定密钥）；**已记录而不一致一律阻断**（不弹确认框、不发凭据、写日志与审计），处置路径是显式的「替换」（Go 侧重新握手取新指纹，确认框同时展示新旧指纹，高风险+审计）或「遗忘」（高风险+审计）。私钥作为凭据 `ssh_key` 加密入库（可选口令短语一并封存），不进日志/审计/IPC 返回。会话上的 `Exec`/`Shell` 经 `Guard`（`remote.exec`/`remote.shell`，写类操作，只读模式下拒绝），审计只记命令摘要与长度，不记命令文本。不支持主机证书（SSH certificate）。交互终端 UI 与 `RemoteService` IPC 见 #29/#30。
- **已实现（#27）**：`internal/protocol/winrm` 在 #23 原型上产品化，实现 `internal/remote.Session`（契约与 #28 SSH 共用，见 PR #100；`Exec(ctx, Command, Streams)` 流式 stdout/stderr + 退出码，取消/超时沿 ctx 传到远端；`Shell` 返回 `remote.ErrShellUnsupported`，交互终端走 SSH #28）；`internal/service/remote` 按（设备, 凭据）管理会话（状态机沿用 §3.3，空闲回收、`remote:status`）。分层：`service/remote` 只依赖 `internal/remote` 接口，具体协议由 `internal/app` 的 `remoteDialer` 装配（archtest 禁止 service 导入 `protocol/winrm`）。**设备授权（#26）**：远程动作的目标只按资产 ID 指定，拨号名与地址由 `access.Guard` 的 `AuthorizeDial` 从台账与授权清单解析（未授权 → `access.out_of_scope`，拨号 0 次）；所有连接与执行先过 `access.Guard` 并写两段式审计；只使用操作员提供的凭据。
  - 分阶段诊断 `Probe`：dns → tcp → tls（仅 HTTPS）→ auth → shell（创建并删除一个空 shell，不执行命令），每阶段实时上报，错误码见 `docs/ipc.md`（`winrm.*`）。HTTPS 复用 §6.1 的 `TLSOptions`/`certpin`：有 pin 只认 pin、不符即中止且不发送任何凭据，不回退到 CA 链/跳过校验，不降级到 HTTP。Basic 仅 HTTPS。
  - 取消与收尾（#89 复审 N7–N10 的处理）：Signal/Delete 各有独立的短超时（`signalTimeout`/`deleteTimeout` 10s，不叠加 `OperationTimeout`）；Signal 走**旁路连接**，不排在 Receive 长轮询后面；调用方输出端（Writer）写失败会取消命令，且写错误优先于 ctx 错误返回；超限/取消后继续 Receive 直到观察到 Done 来核实远端进程已退出，Signal 后 3s（`killGrace`）仍未退出就经旁路删除 shell（终止其下进程），核实不了返回 `ErrCancelUnverified`（`winrm.cancel_unverified`，按「可能仍在运行」处理）；stderr 超出上限时附截断标记。
  - **与上文「传输层自有」设想的差距**：HTTP 上的 NTLM/Kerberos 消息级加密**仍用 `masterzen/winrm` 的实现**（自有 GSS Wrap/Unwrap 未做）；自有的是 HTTPS 传输、连接/取消/超时控制、探测与诊断。因此：① Kerberos 的 OperationTimeout Fault（HTTP 500 密封）无法解封，改为在期限附近识别后**重建 Kerberos 上下文**继续轮询（`conn.renewLocked`，在 Kerberos 请求串行锁内完成，winlab 实测通过）；② 同一 Client 上 Kerberos 的请求串行（命令的执行仍可并发提交，但长轮询会互相排队），并发执行请用多个会话；③ 盐非默认的账号（如内置 `Administrator`）因库写死 `AssumePreAuthentication(true)` 失败，诊断为 `winrm.kerberos.salt_unsupported`（口令正确，改用 Negotiate/NTLM 或重设口令）；④ 不暴露 `KrbCCache`（凭证缓存）路径——没有实现、也就没有验证。是否值得投入自有 Kerberos 封装见 §14。
- SMB：`go-smb2`，用于文件浏览/传输（含只读浏览 SYSVOL 中的 GPO 内容）；传输需操作员确认并审计。

### 6.4 在线探测

`netprobe` 提供 TCP 连接的分阶段探测（不做 DNS，只拨 Guard 给出的已授权地址）；资产层用它判断「实际在线」与「远程管理服务状态」：WinRM 5985/5986、SSH 22 或设备连接配置的端口（SMB 445、RDP 3389 留待后续）。LDAP 中的计算机对象不等于在线主机，两者分开存储与展示。探测只针对授权清单内的设备，带并发与超时上限。

触发方式（负责人已决定）：**定时探测 + 手动探测**，走同一条路径。
- 定时：`service/asset` 的 `RunProbeSchedule` 在应用运行期间每 30 秒检查一次，到期才扫描一轮。间隔按项目配置，默认 **1800 秒**（30 分钟），可配范围 300–86400 秒；可按项目关闭（关闭时零流量）。重新开启后的下一次检查即扫描。扫描前先用 `PartitionInScope` 筛掉未授权设备，它们不产生拒绝记录，也不被连接。
- 手动：`AssetService.Probe(ids)`，按设备并行，结果经事件 `asset:probed` 推送，同时作为返回值。
- 并发上限 8；TCP 连接超时 3 秒，每项服务识别超时 4 秒；探测可取消，被取消的探测不写记录、不推送结果。
- 拨号：先经 Guard（手动 `asset.probe`、定时 `asset.probe_scheduled`）再经 `AuthorizeDial` 取得允许的地址；未授权或解析结果不在范围内的设备不发出任何包。

服务识别只做无凭据握手（`protocol/svcprobe`）：WinRM 发送不带认证头的 WS-Man Identify，返回 401 加 `WWW-Authenticate` 即 `auth_required`；SSH 只读版本行（`SSH-` 开头），不做密钥交换。WinRM HTTPS 识别按 §6.1 校验证书，不跳过校验：该主机有固定指纹（pin）时只认指纹，指纹不符不回退到 CA 或跳过校验；没有 pin 时按系统根证书加设备连接配置的 CA（`device_conns.ca_pem`）校验。证书不受信（主机名不符、不受信的颁发者、已过期、指纹不符等）时，握手在发出任何 HTTP 请求之前失败，因此不发送口令、也不发送 Identify，服务记为 `untrusted_cert`。固定来源出错时整次探测失败，不触碰网络（fail closed）。每项服务的状态为 `available` / `auth_required` / `unidentified`（连上但不是该协议）/ `closed`（连接被拒，说明主机在线）/ `filtered`（超时或不可达，不断言为防火墙拦截）/ `untrusted_cert`（WinRM HTTPS 监听中但证书不受信，见上一段）。任一项服务应答（含 `untrusted_cert`）即视为在线。

结果追加写入 `asset_probes`（最新一行为当前状态，带探测时间），不改授权列；`online` 为 NULL 表示未能判断（如拨号被拒绝）。目录设备的探测地址与登记 IP 不同时，经 `SetObservedIP` 回填（仅已授权的目录设备，撤销逻辑沿用 §3.1 的范围检查）。

审计：手动探测的判定与结果都写审计；定时探测的拒绝一律写审计，允许的结果不逐条审计（`asset.probe_scheduled` 的 `AuditAllowed` 为假，否则每台设备每天约 48 行）。

### 6.5 诊断模型

```go
type StageResult struct {
    Stage   string        // dns | tcp | tls | kerberos | bind | rootdse（远程协议另有 auth | shell 等）
    Status  string        // ok | failed | skipped
    Elapsed time.Duration
    Detail  string        // 成功时的关键信息（解析到的 IP、TLS 版本/证书指纹、协商的 SASL 等）
    Error   *Diagnosis    // 失败时：Code、用户可读原因、建议动作；原始错误已脱敏
}
```

每一阶段独立计时与报错：前一阶段失败则后续阶段标记 `skipped`。常见错误给出可操作建议，例如：`LDAP 49 data 52e` → 凭据无效；`data 775` → 账户被锁定；`data 532/701` → 密码/账户过期；结果码 8 → 域控要求签名；证书未知颁发机构 → 提示导入 CA，而不是直接建议跳过校验。

## 7. IPC 服务清单（MyGo 绑定）

前端通过 `mygo generate` 生成的 `frontend/src/mygo.ts` 调用 Go 服务。约定：

- 所有方法第一个参数是 `context.Context`（页面离开、窗口关闭或前端 `AbortSignal` 取消时自动取消）。
- 长耗时/流式结果用 `*mygo.Channel[T]` 参数（Go → 页面单向）；页面 → Go 的输入用普通方法。
- 通知用 typed 事件（`mygo.NewEvent[T]`），由 `ipc` 广播。
- 输入输出是 `internal/ipc` 内定义的 DTO（`json` 标签），与内部实体分离；**任何方法都不返回密钥/密码/令牌明文**。
- 逐方法文档由 `docs/ipc.md` 维护。MyGo 会暴露绑定类型的全部导出方法，因此 `internal/ipc/surface_test.go` 锁定每个服务的导出方法清单：新增或删除方法必须同时改测试与 `docs/ipc.md`（#13）。

### 7.1 服务与方法（节选）

| 服务 | 阶段 | 方法（节选） | 说明 |
|---|---|---|---|
| `SystemService` | P1 | `Info()`、`Health()`、`OpenExternal(url)` | 版本、平台、是否开发构建、数据目录、当前操作者；`Health` 给出数据库与钥匙串两个组件的状态；`OpenExternal` 只接受 http(s)，交给系统浏览器打开 |
| `SettingsService` | P1 | `Get(key)`、`Set(key, value)`、`List()` | 界面偏好（主题、语言、表格密度等）；`Set` 只接受键白名单，安全开关不在其中（§3.1） |
| `DomainService` | P1 | `List()`、`Get(id)`、`Create(input)`、`Update(id, input)`、`Delete(id)`、`Discover(input, diag)`、`Test(id, diag)`、`TestDraft(input, diag)`；P2：`PinCertificate(id, host, mode)`（mode：`replace` 只留新钥 | `add` 加为备用）、`UnpinCertificate(id, host, spkiSha256)`（空 = 该主机全部） | 域连接 CRUD、RootDSE 自动识别、分阶段连接测试（`diag` 为 `*Channel[StageResult]`）；`Create`/`Update` 中的安全降级字段（关闭域只读、`tls_skip_verify`、`allow_plaintext_bind`）按高风险处理；证书 pin 只能经 `PinCertificate`/`UnpinCertificate` 设置（高风险，§6.1） |
| `CredentialService` | P1 基础 / P5 完整 | `List()`、`Create(input)`、`Update(id, input)`、`Delete(id)`；P5：`Rotate`、范围与过期 | 永不返回明文 |
| `AuditService` | P1 查询 / P5 导出 | `List(filter, offset, limit)`、`Verify()`（校验哈希链，断链时给出序号）；P5（#42）：`Export(filter)` | 查询本身不写审计，校验会留痕 |
| `DirectoryService` | P2 | `Children`、`Entry`、`Search(…, out)`、`AddEntry`、`ModifyEntry`、`DeleteEntry`、`MoveEntry`、`LdifService`（`PickFile`/`Preview`/`Import`/`Export`，#19）、`Trusts(domainId)`、`ACL(domainId, dn)`、`GPOs(domainId)`（#20，只读已实现；ACL 为敏感读取动作 `directory.read_acl`，MCP 暂不暴露）、`SavedQueries`、`RevealSecret(dn, attr)` | 写操作必经 Guard 与审计；敏感属性默认遮蔽，查看经 Guard（§8.3） |
| `ObjectService`（原计划拆为 `UserService` / `ComputerService` / `GroupService` / `OUService`，实现合为一个按 `kind` 区分的类型化服务） | P2 | `List`、`Get`、`Create*`（用户/组/计算机/OU）、`Update`、`Delete`、`SetEnabled`、`Unlock`、`ResetPassword`/`ChangePassword`、`AddMembers`/`RemoveMembers`、`Move`、`Rename` | 基于目录服务的类型化视图，写入全部委托 `service/directory` 的写管线（Guard、两段式审计、写模式限时、乐观并发）；重置/修改密码仅限加密连接（§6.1），动作 `directory.reset_password`/`directory.change_password` 恒为高风险（原生确认）；类型化的移动与删除恒为高风险；启用用户须先有口令（见 §6.1）；计算机页列出的是目录账户，不是在线设备 |
| `AssetService` | P3 | `List(filter)`、`Groups`、`Get`、`Create/Update/Delete`（手工设备）、`Sync(domainId, opts)` + `SyncStatus`（#24 已实现，进度事件 `asset:sync`）、`PickImportFile/ImportPreview/Import`、`Export`（#24 已实现）、`SetAuthorized`（#26）、`SetTags`、`SetNote`、`SetFavorite`、`Probe(ids)`、`ProbeConfig()`、`SetProbeConfig(in)`（#25） | 区分 LDAP 计算机对象与实测在线设备；`Probe` 是手动探测，定时探测由服务内部调度，开关与间隔经 `ProbeConfig`/`SetProbeConfig`（§6.4） |
| `RemoteService` | P3/P4 | `Connect`、`Disconnect`、`Exec(…, out)`、`OpenTerminal(sessionId, opts, out)`、`TerminalWrite(termId, data)`、`TerminalResize(termId, cols, rows)`、`CloseTerminal(termId)`、`SystemInfo`、`Processes`、`Services`、`EventLogs`、`Files.*`、`Network`、`Disks` | 仅授权清单内设备 |
| `TaskService` | P5 | `Create`、`Submit`、`Approve`、`Reject`、`Cancel`、`List`、`Get`、`StreamOutput(taskId, out)` | 队列、并发、超时、审批、目标清单确认；`Approve` 由原生确认框完成（§3.1） |
| `AccessService` | P1 起 | `State()`、`EnableWriteMode(minutes)`、`SetReadOnly()`、`SetDistinctApprover(on)`（P1）；P3：授权清单；P5：操作者、角色、项目、范围 | 开启写模式为高风险且限时（默认 45 分钟），`SetReadOnly` 只做收紧；关闭审批人约束为高风险（§3.1）。不提供「确认」「签发凭证」类方法：高风险确认由 Go 侧原生确认框完成 |
| `McpService` | P6 | `Status`、`Start`、`Stop`、`Tokens`、`Tools()`、`Proposals`、`Approve/Reject` | `Start` 为高风险；`Approve` 由原生确认框完成 |

事件：`domain:status`、`remote:status`、`audit:appended`、`access:changed`、`asset:probed`、`task:updated`、`task:output`、`mcp:proposal`。

### 7.2 统一错误处理

MyGo 只把错误文本传给页面，因此约定线格式：`ipc` 层把所有返回的 `error` 统一转换为 `ipc.AppError`，其 `Error()` 文本是一个单行 JSON：

```json
{"code":"ldap.bind.invalid_credentials","message":"用户名或密码不正确","stage":"bind","hint":"检查账号是否为 UPN 或 DOMAIN\\user 格式","retryable":false}
```

- `code` 为稳定的点分错误码（供界面分类处理与测试断言）；`message`/`hint` 为面向用户的可读文本；所有字段已脱敏。
- 前端统一经 `toAppError(err)` 解析（`isCallError` → 解析 JSON；解析失败或非 `CallError` 归为 `internal`，只显示通用提示）；页面代码不直接读 `err.message`。
- 未识别的内部错误在 `ipc` 层收敛为 `internal`，原始错误经 `redact` 脱敏后只写本地日志，不发往页面。
- 分阶段诊断（§6.5）是**数据**而不是错误：经 Channel 或返回值传递，即使最终失败也能展示完整阶段信息。
- 备选方案（所有方法返回 `Result<T>` 联合类型）被否决：丢失 Promise 的 reject 语义，且使每个调用点都要手工分支。

## 8. 安全设计

### 8.1 威胁模型（摘要）

| 资产 | 威胁 | 缓解 |
|---|---|---|
| 域凭据 | 数据库文件被拷走 | 凭据信封加密；主密钥在系统钥匙串，不落盘 |
| 域凭据 | 日志/崩溃信息泄露 | `redact` 统一脱敏；凭据使用 `secret.Bytes`（`String()`/`MarshalJSON` 返回 `***`） |
| 本机 Go 服务 | 目标环境数据（属性、日志、命令输出）注入脚本后调用全部绑定 | 纯文本渲染；禁用 `dangerouslySetInnerHTML`（ESLint 强制）；CSP（含禁止子框架）；导航允许清单；不加载第三方页面、不注册预览用自定义协议（§2.2）；终端转义序列过滤（§10） |
| 本机 Go 服务 | 被注入的页面脚本自己发起并「确认」高风险动作，或关掉只读模式 | 高风险确认与审批由 Go 弹原生确认框，页面拿不到也不需要确认凭证；安全开关不走通用设置接口（§3.1） |
| 域凭据 | 在明文 LDAP 上绑定，口令被窃听 | 明文连接默认不发送凭据；显式开启属高风险并持续警示；StartTLS 失败不回退；改密码只走加密连接（§6.1、§6.2） |
| 目录里的秘密（LAPS 口令、BitLocker 恢复密钥、gMSA 口令等） | 经界面、导出、日志、审计、MCP 外泄 | 敏感属性清单：MCP 一律剔除；界面默认遮蔽，查看需确认并审计；导出默认排除；日志与审计不含值（§8.3） |
| 被管目标 | AI/MCP 越权执行 | MCP 工具分级（§8.4）：会登录设备的查询只跑内置固定查询且按令牌默认关闭；写/执行只生成提案，须人工审批；令牌 + 回环绑定 + `Origin`/`Host` 校验 |
| 被管目标 | 误操作、批量破坏 | 授权白名单（默认拒绝）；批量前目标清单确认；高风险二次确认；并发限制；只读模式 |
| 审计 | 事后篡改 | 哈希链，`Verify()` 可检测；判定与结果两段记录；P5 支持导出/外发到外部日志 |
| 传输 | 中间人 | 默认校验 TLS；可按服务器固定证书公钥（SPKI SHA-256），固定后只认 pin，校验失败不回退（§6.1）；跳过校验需显式开启（高风险、原生确认）、界面持续警示并写审计；明文 LDAP 见上；SSH 主机密钥固定 |
| 本机 | 同一用户下的其他程序 | 不在防护范围内（系统钥匙串同样不防同用户进程）；文档明示 |

### 8.2 凭据加密

信封加密（Envelope encryption）：

1. 首次需要时生成 32 字节主密钥 `MK`，存入 `KeyStore`（`mygo.Secrets`；服务名为应用 identifier，开发版自动隔离）。访问钥匙串只发生在 `App.WhenReady` 之后。
2. 每条凭据：随机 12 字节 nonce，`AES-256-GCM(MK, nonce, plaintext, aad = credential_id ‖ key_version)`，密文与 nonce 入库；`aad` 绑定记录防止密文被挪用到其他记录。
3. `key_version` 支持主密钥轮换（重新加密全部凭据，P5）。
4. `KeyStore` 不可用（`errors.ErrUnsupported`、用户拒绝授权）时**拒绝保存凭据**（`credential.keystore_unavailable`），绝不回退为明文或硬编码密钥。Phase 1 到此为止：没有「只在本次会话内存里保留、不落库的凭据」这一形态，是否提供在 P5-6（#41）决定。
5. 解密后的明文只存在于调用栈内存，使用 `secret.Bytes` 并在使用后 `Zero()`；不进日志、不进审计 detail、不通过 IPC 返回。

### 8.3 授权与审计

- RBAC（P5）：角色（`admin`/`operator`/`auditor`/`readonly`）→ 动作（`domain.read`、`directory.write`、`remote.exec`、`task.approve`…）。
- 项目/演练范围隔离：域与设备必须属于当前项目的授权白名单，否则 Guard 拒绝（无论 UI 还是 MCP）。
- 全局只读模式与每域只读：只读生效时所有写类 Action 在 Guard 层被拒绝，而非依赖 UI 隐藏按钮。全局默认只读；开启写模式是高风险 Action 且限时（默认 45 分钟，到期自动回到只读），只能经 `AccessService.EnableWriteMode`（§3.1），不能经通用设置接口。
- 高风险动作（删除/移动目录对象、重置密码、终止进程、停服务、删文件、跳过 TLS 校验、允许明文绑定、固定或替换域控证书、开启写模式、关闭审批人约束、读取敏感属性等）由原生确认框二次确认（§3.1）；风险只分普通写与高风险两级。多设备任务需要审批；审批人是否须不同于发起人可配置，默认关闭时由本人经原生确认框确认（§3.1）。
- 审计（两段式）：Guard 写**判定**记录（允许/拒绝及原因）；动作结束后调用方经 `Grant.Finish` 追加**结果**记录（它包了一层 `Grant.Done`：动作本身成功但结果记录写不进审计时，向调用方返回错误而不是静默吞掉）（成功/失败/取消、错误码、耗时）。两条记录以 `request_id` 关联；只有判定、没有结果的（例如应用中途退出）在界面上标为「结果未知」。覆盖范围：域增删改、连接测试、目录写操作、远程连接与执行、文件传输、审批、凭据使用、安全开关与设置变更、MCP 调用，均记录 `actor/action/target/result/risk/detail`；详情已脱敏；哈希链。
- 敏感属性（**唯一清单**在 `internal/redact`（`SensitiveAttributes` 与 `sensitiveOIDs`），日志、审计、MCP、界面共用，变更需评审；`service/directory` 只引用它，不另存一份）：
  - 清单：口令与密钥类 `unicodePwd`、`userPassword`、`unixUserPassword`、`msSFU30Password`、`dBCSPwd`、`ntPwdHistory`、`lmPwdHistory`、`supplementalCredentials`、`trustAuthIncoming`、`trustAuthOutgoing`、`initialAuthIncoming`、`initialAuthOutgoing`、`currentValue`、`priorValue`；LAPS `ms-Mcs-AdmPwd`、`msLAPS-Password`、`msLAPS-EncryptedPassword`、`msLAPS-EncryptedPasswordHistory`、`msLAPS-EncryptedDSRMPassword`、`msLAPS-EncryptedDSRMPasswordHistory`；BitLocker `msFVE-RecoveryPassword`、`msFVE-KeyPackage`；gMSA `msDS-ManagedPassword`；以及 schema 中 `searchFlags` 带机密位（`0x80`）的属性。
  - 匹配规则：按 LDAP 属性描述的**基名**判断，大小写不敏感，去掉 `;option`（如 `unicodePwd;binary`、`ms-Mcs-AdmPwd;range=0-*`）与 `oid.` 前缀；数字 OID（`1.2.840.113556.1.4.90` = `unicodePwd`）与名字等价——静态清单带已知 OID，机密属性集同时登记 `attributeID`；数字 OID 先规范化（去 `OID.` 前缀、去各段前导零，`1.2.840.113556.1.4.090` 与 `…4.90` 等价），再由目录服务按该域架构（`attributeID` ↔ `lDAPDisplayName`，结果缓存）解析成名字，用名字与机密属性集判断；**解析不到的数字 OID 一律按敏感处理**（失败即敏感，宁可多屏蔽）。**机密属性集载入失败（含调用方取消请求）同样 fail-closed**：失败不缓存、不留空窗期（下一次请求即重试），载入成功前除一小撮已知非敏感属性（`cn`、`objectClass`、`member` 等，`knownNonSensitive`）外的属性都按敏感处理——MCP 过滤/请求被拒绝并提示稍后重试，界面侧条目里未知属性被屏蔽。不指定属性的扩展匹配（如 `(:caseExactMatch:=x)`）会作用于条目的全部属性，等于引用了敏感属性，同样按敏感处理。请求与返回两侧、MCP 过滤拒绝、`directory.read_sensitive` 审计都用同一个判断函数（`Service.sensitiveNames`）。到期时间类属性（`ms-Mcs-AdmPwdExpirationTime`、`msLAPS-PasswordExpirationTime`）不是秘密，不在清单里。
  - MCP：结果里一律剔除值（只返回属性名与「已屏蔽」标记）；过滤条件引用敏感属性的查询直接拒绝，防止用子串匹配逐位探测。
  - 界面：默认遮蔽。查看单个值走 `DirectoryService.RevealSecret` → Guard `directory.read_secret`（高风险、原生确认）并写审计；值不进前端缓存，离开页面即清除。
  - 导出：LDIF 等导出默认排除；要包含它们同样需要 `directory.read_secret`。
  - 审计与日志：只记属性名与目标 DN，从不记录值；`redact` 的字段名规则包含上述属性名。
- 会话超时与连接回收：见 §3.3；P5 的应用锁在超时/锁屏后要求重新解锁。
- 防未授权调用：IPC 只能被应用自己的页面调用（MyGo 信任模型 + §2.2 的导航允许清单与 CSP）；MCP 见 §8.4。
- 日志：`slog` + 脱敏 Handler（字段名黑名单 + 值模式匹配，如 `password`、`secret`、`token`、`Authorization`、绑定密码、Kerberos 票据）；新增敏感字段须补规则与测试。

### 8.4 AI / MCP（Phase 6）

- 传输：Streamable HTTP，仅监听 `127.0.0.1`，**默认关闭**，由操作员在 MCP Server 页面开启；是否另提供 stdio 桥接程序在 #44 评估。
- 认证：每个客户端独立随机令牌（库中只存哈希），可绑定项目与范围，可吊销；校验 `Origin`/`Host` 防 DNS rebinding。
- 工具分级（需求里的 13 个查询工具 + 1 个提案工具）：

  | 级别 | 工具 | 行为 | Guard Action |
  |---|---|---|---|
  | `read` | `list_domains`、`get_domain_info`、`search_ldap`、`list_domain_users`、`list_domain_computers`、`list_domain_groups`、`get_host_info`、`list_tasks`、`get_task_result` | 只读本地数据库与 LDAP；`get_host_info` 只返回台账里已有的数据，不连接设备 | `domain.read`、`directory.read`、`asset.read`、`task.read` |
  | `probe` | `check_management_status` | 对授权清单内的设备做端口与协议握手探测；不认证、不执行 | `asset.probe` |
  | `remote-read` | `list_host_services`、`list_host_processes`、`get_event_logs` | 用已保存的凭据经 WinRM/SSH 登录设备，运行**服务端内置的固定查询**。它们在协议层面是远程执行，不是「只读」 | `remote.query` |
  | `propose` | `propose_management_task` | 只写入待审批提案 | `task.propose` |

- `remote-read` 的约束：查询脚本是随程序发布的常量；工具参数只有带类型与范围校验的数据（主机 ID、日志名、时间范围、事件 ID、条数上限），作为参数传给脚本，绝不拼接进脚本文本，也不接受任何脚本、命令或过滤表达式。仅限授权清单内的设备；每个令牌要单独开启「允许远程只读」（默认关闭）；有并发与频率上限；返回前按 `redact` 规则处理（例如进程命令行里的口令）。
- 所有工具的返回都剔除敏感属性（§8.3）。
- 不存在直接执行类工具。执行只能由操作员在界面批准（原生确认框，§3.1）后经任务中心进行。
- 所有调用写审计（`actor = mcp:<client>`），与 UI 走同一批服务与 Guard。

## 9. 任务中心与调度（Phase 5）

- 任务 = 一个操作的描述（脚本/命令/内置动作）+ 目标集合 + 风险等级 + 超时 + 并发设置。
- 状态机：`draft → pending_approval → queued → running → succeeded | failed | cancelled | timed_out`（单设备的普通写任务由发起者确认后直接 `queued`；「审批人须不同于发起人」关闭时，高风险与多设备任务由本人经原生确认框确认后同样直接 `queued`，不产生审批请求，§3.1）。
- 批量前界面展示目标清单与完整内容，由操作员确认；审批绑定到任务内容与目标的摘要，内容或目标变更后原审批失效；批准动作由原生确认框完成；开启「审批人须不同于发起人」时，发起人不能批准自己的任务（§3.1）。
- 调度器：全局并发上限 + 每设备串行；运行时输出写 `task_output_chunks` 并经 Channel/事件实时推送；失败诊断分类（连接失败/认证失败/权限不足/超时/执行错误）。
- 取消与超时通过 `context` 传播到协议层，并确认远端执行已终止：任务在远端启动时记录进程标识，取消/超时后终止该进程（树），再用独立查询确认它已不存在；确认不了的标为「远端状态未知」，不标为已取消。
- 应用重启后 `running` 任务标记为中断并可重试，不自动重跑。

## 10. 前端架构

视觉与交互规范以 `docs/design/`（设计系统 `DESIGN-SYSTEM.md`、页面设计 `UI-DESIGN.md`，由 UI 设计线程在 #14 产出）为准，本文只约定工程结构与安全约束。

- 工程：`frontend/`，Vite + React + TypeScript + Tailwind v4 + shadcn/ui；Hash Router。
- 外壳：左侧导航 14 项（Overview、Domains、LDAP Explorer、Users、Computers、Groups、Organizational Units、Group Policies、Remote Management、Tasks、Credentials、Audit Logs、MCP Server、Settings）+ 顶栏（项目/域切换、主题切换、只读/写模式指示（写模式显示剩余时间）、连接状态）。未到期的页面显示注明所属 Phase 的空态，不放假数据。
- 计算机详情：多 Tab——Overview、Properties、Terminal、Files、Processes、Services、Event Logs、Task History（P3 搭框架并交付前三个，P4 交付 Files/Processes/Services/Event Logs，P5 交付 Task History）。
- 终端：xterm.js，多标签、连接状态、历史、实时输出（P3）；输出来自 Channel，输入经 `TerminalWrite`。
- 终端输出是来自目标设备的不可信数据，xterm.js 按以下方式配置（#29）：不加载 ClipboardAddon，不处理 OSC 52（远端不能读写本机剪贴板）；OSC 8 超链接与 WebLinks 经自定义 `linkHandler`，只接受 http(s)，显示完整 URL 由操作员确认后经 Go 交给系统浏览器，从不在应用窗口内打开；不响应 OSC 0/2 的改标题请求（标签名只来自本地会话信息）；不启用图像等会解码远端二进制数据的插件。
- 深浅色：默认跟随系统，用户可覆盖（存 `settings` 的 `ui.theme`）；配色克制，不使用渐变/霓虹。设计系统 token（`frontend/src/styles/tokens.css`，深浅色）已落到 Tailwind v4 `@theme`；`html` 的 `.dark` 类由 `public/boot.js`（外部脚本，不放宽 CSP）在首屏前设置。主题变更经设置服务的写入回调交给 `internal/platform.UIPrefs`，调用 `mygo.Theme.SetSource` 同步原生窗口外观（标题栏、窗口背景色 `light-dark(...)`、原生对话框），启动时在窗口创建之前按已保存的 `ui.theme` 应用。窗口保持系统原生标题栏（设计稿 §7 的 hiddenInset 自绘标题栏未做，见 §13）。原生确认框语言随 `ui.language`（zh-CN/en）：固定文案在 `internal/platform/confirm_i18n.go`，标题行取 `ConfirmRequest.SummaryEN`、风险项取 `RisksEN`（服务提供，缺省回退中文）；审计里记录的 Summary 始终是中文。
- 界面语言（负责人已决定）：简体中文与 English，默认简体中文；用户可在 Settings 切换（存 `settings`，在 `SettingsService.Set` 的键白名单内）。文案集中在 `frontend/src/i18n`，两种语言的键集合一致并有测试保证，组件里不写死文案。后端不把成品句子交给界面拼接：错误按 `AppError.code` 在前端本地化，`message` 只作兜底。原生确认框的文案由 Go 生成，应跟随当前界面语言（Phase 1 的实现只有中文，随 #17 补齐）。来自目标环境的原始数据（DN、属性名与值、事件日志、命令输出）不翻译。设计稿的界面文案是英文，中文文案在实现时确定，版面不能依赖固定的文字宽度。
- 数据访问：TanStack Query 封装 typed IPC；流式输出把 `Channel` 当作 `AsyncIterable` 消费；错误统一经 `toAppError`。
- **无 Mock**：在普通浏览器里打开（没有 MyGo 运行时）时，界面显示「需要在 TouchAD 桌面程序中运行」，调用直接失败，不伪造数据。
- 渲染约束：所有来自目标环境的字符串按纯文本渲染；禁止 `dangerouslySetInnerHTML`（ESLint 规则强制）；CSP 见 §2.2。

## 11. 测试策略

| 层级 | 做法 | 运行位置 |
|---|---|---|
| 单元测试 | 针对接口：fake `ldapx.Conn`/`KeyStore`/时钟只出现在 `_test.go`；表驱动；覆盖加解密、迁移器、仓储、诊断阶段、脱敏、Guard | `go test ./...`（Windows/macOS/Linux CI） |
| 仓储测试 | 对真实 SQLite（临时文件）跑接口一致性测试套件，P5 对 PostgreSQL 复用 | 同上 |
| 集成测试 | **真实协议**连接隔离的 Samba AD DC（`-tags integration`）：LDAP/LDAPS/StartTLS/GC、简单绑定、Kerberos、RootDSE 识别、各阶段错误（错误密码、未知主机、端口关闭、证书不受信、KDC 不可达、要求签名、明文绑定默认被客户端拒绝） | ubuntu runner + docker compose |
| Windows 协议集成（非域） | **真实协议**连接 runner 本机：WinRM（WinRS）、OpenSSH、SMB、进程、服务、事件日志、网络、磁盘（`-tags winhost`，§11.2） | `windows-latest` runner，每个 PR，P3 起 |
| Windows 域端到端 | 真实 Windows 域（域控 + 成员机）：加域、Kerberos（含到 WinRM 与 LDAP channel binding）、GPO/SYSVOL、ACL（`-tags winlab`，§11.2） | 开发者本机实验环境，按需运行并在 PR 贴输出，P3 起 |
| 前端 | `tsc --noEmit`、ESLint、Vitest（组件与纯函数）、`vite build` | CI |
| 应用构建 | `mygo build` 产出 Windows 安装包（NSIS）与 macOS app/dmg，CI 断言安装包存在并上传为产物 | windows-latest / macos-latest |
| 冒烟 | CI 对构建产物运行 `--selfcheck`（写出构建信息后退出，不创建窗口），断言不是开发构建。窗口级的启动冒烟尚未自动化（可用 `Page.Eval` 评估），实机行为靠负责人抽检（#12） | windows-latest / macos-latest |

### 11.1 隔离 AD 实验环境（`deploy/samba-ad`）

- `docker compose up -d --build --wait` 启动两个互不相通的同名 Samba AD 域控：`dc-strict` 与 `dc-lenient`，区别只在 LDAP 签名配置（§6.2）；端口与账号见 `deploy/samba-ad/README.md`（预置域、若干用户/计算机/组/OU、测试账号，**仅含公开的测试口令，不得复用真实口令**）。
- 端口只映射到 `127.0.0.1`（LDAP/LDAPS/GC/Kerberos），集成测试通过 `Endpoint.Addr` 与显式 KDC 列表连接，不依赖本机 DNS 也不占用特权端口。
- 自签 CA 由容器生成并导出，测试覆盖「导入 CA」与「跳过校验」两条路径；证书固定（#60）再加三条：固定后连接、换密钥后被拒绝、同密钥换发后仍通过。
- 没启动靶场时集成测试默认跳过；CI 设 `TOUCHAD_REQUIRE_LAB=1`，此时改为失败，避免静默没测。
- 定位：开发者与 CI 的**隔离靶场**；不连接真实企业域；脚本与文档明确标注用途，防止被误指向生产环境。
- Samba 不提供 WinRM/Windows 事件日志：Phase 3–6 的 Windows 侧测试由 §11.2 的两套环境承担；Samba 容器继续负责 CI 中的 LDAP/目录类集成测试。

### 11.2 Windows 测试环境

负责人已决定（2026-11-30）采用「CI Windows runner + 本机评估版虚拟机」两者结合，与 Samba 容器分工如下：

| 环境 | 覆盖 | 运行方式 | 限制 |
|---|---|---|---|
| Samba AD 容器（`deploy/samba-ad`，#11 #22） | LDAP/LDAPS/StartTLS/GC、Kerberos 绑定、目录读写、LDIF、信任/ACL/GPO 的 LDAP 元数据 | ubuntu runner，每个 PR（`-tags integration`） | 不是 Windows：无 WinRM/事件日志/Windows 服务 |
| CI Windows 本机（`windows-latest`，#23 起；`winhost` job，`deploy/windows-ci/setup-winhost.ps1`） | 在 job 内启用 WinRM（HTTP 5985 + HTTPS 5986）与 OpenSSH Server、创建测试专用本地管理员，对 `localhost` 做 WinRM/SSH/SMB/进程/服务/事件日志/网络/磁盘的真实集成测试（已落地：WinRM NTLM 加密、HTTPS 固定、OpenSSH 主机密钥固定） | windows runner，每个 PR（`-tags winhost`）；公开仓库免费 | runner 不能重启，故不在其上建域控；不是域成员，覆盖不到 Kerberos、GPO、域账号授权 |
| 本机 Windows 域实验环境（`deploy/windows-lab`，#51） | Windows Server Core 域控 + 1 台成员机：加域、Kerberos（到 LDAP 与 WinRM）、LDAP channel binding（#21）、GPO/SYSVOL、ACL，以及发布前的端到端场景（#48） | 开发者本机脚本一键搭建/销毁（QEMU/KVM + libvirt，已落地：`deploy/windows-lab/README.md`；重建约 30 分钟、还原快照约 40 秒、两台共 3.5 GB 内存），按需启停；`-tags winlab`，结果贴在 PR | 不进 CI；宿主内存紧（8 核 / 13 GB），两台虚拟机不常驻；评估版有期限 |

- 本机实验环境使用微软官方免费评估版 ISO（Windows Server 180 天、Windows 11 Enterprise 90 天），由使用者自行获取；ISO、磁盘镜像、产品密钥不入库，到期用脚本重建。
- 虚拟机只接入仅宿主可达的隔离网络；测试账号口令是公开的测试口令，只用于该环境。
- 必须放 `winlab` 的用例（#23 清单，`docs/spikes/winrm-psrp.md` §7）：Kerberos/Negotiate WinRM 与 `CbtHardeningLevel=Strict`、域账号/组授权差异、GPO 对 WinRM/PowerShell 的影响、DC 专属接口、域服务与域控服务的启停、重启机器、SMB 的 Kerberos 认证。
- 测试专用服务（测试中自建、用完即删的服务）的启停、重启、启动类型修改，以及结束测试自建的进程，不依赖域，放 `winhost`（#31 的取舍）。
- 用例归属原则：能在 CI Windows 本机验证的一律放 `winhost`（每个 PR 自动跑）；只有依赖域的用例才放 `winlab`，并在 PR 中贴出运行输出。`winlab` 用例没有运行就合并的，必须在 PR 里明说。

## 12. 构建、打包与发布

- 开发：`bun run dev`（`mygo dev`，前端热重载 + Go 重启）。
- 生成：`bun run generate`（`mygo generate`）更新 `frontend/src/mygo.ts`；生成物提交入库，CI 校验是否最新。
- 构建：`bun run build`（`mygo build`）：Windows NSIS 安装包 + exe；macOS `.app` + `.dmg`。
- CI（#12，`.github/workflows/ci.yml`，全程 `CGO_ENABLED=0`）三个 job：
  - 一致性检查（ubuntu）：`gofmt`、`go mod tidy` 无差异、`internal/archtest`（§3 的导入规则、`mygo` 导入面、禁用 `NTLMBind*`、前端禁用写法、CSP 基线）、`bun run generate` 后 `frontend/src/mygo.ts` 无差异。
  - 构建与测试（`windows-latest`、`macos-latest`）：`go vet`、`go test`、前端 lint/typecheck/单测、`mygo build`；对构建产物检查 CSP 基线、用 `--selfcheck` 断言不是开发构建、（Windows）用 `--webview-check` 断言有/无 WebView2 运行时的检测结果与退出码（§12.4）、断言安装包已生成（Windows `*-setup-*.exe`，macOS `.dmg`），并上传产物。
  - 集成测试（ubuntu）：启动 Samba AD 靶场，运行 `go test -tags integration`（§11.1）。
- 签名/公证与自动更新（MyGo 支持签名更新）在 P6-6（#49）处理；此前产物为未签名构建（macOS 需手动放行，Windows 有 SmartScreen 提示）。

### 12.4 Windows：缺少 WebView2 运行时（#71）

问题：Windows 10 不一定带 WebView2 运行时（Windows 11 自带）。MyGo 的安装包不装它，缺失时创建首个窗口会 panic：进程以退出码 2 结束，GUI 子系统下用户什么也看不到（#12 的 Win10 22H2 实机复现）。

做法（两层，都不引入 cgo；应用层不自己读注册表，直接用 MyGo 的判定）：

1. **启动前检测 + 原生提示（定论性的一层）**：`App.WhenReady` 里、打开数据库等有副作用的动作**之前**，由 `internal/platform.StartupGuard.Check` 调 `mygo.WebViewAvailable()`（MyGo 自己创建窗口时用的同一套查找：Evergreen 注册表、固定版本目录与 `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`，只读、不依赖窗口）。缺失则弹出系统原生消息框（不需要 WebView），按系统界面语言显示中文或英文，说明原因，给出在线引导程序链接 `https://go.microsoft.com/fwlink/p/?LinkId=2124703` 与离线安装页；按钮「打开下载页面 / 退出」，Esc 即退出；随后以**退出码 3**（`platform.ExitWebViewMissing`）结束，同时向 stderr 写一行诊断。运行时存在时没有任何额外动作。运行时文件在、但 MyGo 同步创建窗口失败（`mygo: cannot create window: …` 的 panic，如客户端库加载失败）时，`OpenMainWindowOrExit` 弹原生错误框，先 `a.Close()`（`App.Exit` 不触发 `OnWillQuit`，需自己收尾数据库）再以**退出码 4**（`ExitWindowFailed`）结束；只接这一种 panic，其它 panic（编程错误）原样抛出，不被误报成 WebView2 故障。退出码 2 仍专指 Go 运行时崩溃。

检测的边界（如实记录）：
- **不比较最低版本**：MyGo 的查找只看运行时是否存在；Evergreen 会自动更新，实际风险低。运行时过旧而缺少新接口时不会被识别。
- **异步失败不覆盖**：运行时文件在、DLL 也能加载，但之后异步创建浏览器环境失败（浏览器进程起不来、被策略拦截）时，MyGo 只在回调里写日志，用户看到空白窗口，**不会走退出码 4**。这是已知缺口，由 #92 跟踪（连同最低版本检查与 `a.Start` 失败的原生提示）。
- **安装器与应用的判定标准不同**：安装器读 Stable 通道 `Clients\{F3017226-…}` 的 `pv`（微软文档的检测方法）；应用经 MyGo 读 4 个通道 `ClientState` 记录的安装目录，并检查磁盘上的 `msedgewebview2.exe` 与客户端库。注册表里有残留登记、文件已被删除时，安装器认为「有」、应用认为「无」。应用启动时的检测是定论，安装器只是尽早告知，所以这个差异可以接受；不在 NSIS 里复刻磁盘检查，以免两套逻辑漂移。
2. **安装包结束时引导（尽早告知，不拦截）**：`packaging/windows/installer.nsh`（经 `mygo.config.ts` 的 `windows.installerInclude`）在 `customInstall` 里读 EdgeUpdate 客户端键 `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` 的 `pv`（HKLM 32/64 位视图与 HKCU），缺失时弹中英提示并可打开下载页；**不中止安装**；静默安装（`/S`）不弹窗、退出码不变，只在安装日志里记一行。

为什么不在安装包里捆绑 Evergreen 引导程序（评估过，暂不采用）：
- 引导程序是微软持续更新的在线下载器，没有稳定的固定哈希可钉；把二进制提交进仓库或构建时下载，都会让本地/CI 构建依赖外网与上游内容，并引入需要验签的供应链环节（只能靠 Authenticode）。
- 权限模型不是障碍：按微软文档，在**非提权**进程里运行引导程序或离线安装包会按用户安装、无需管理员权限，提权运行则按机器安装。所以安装包里静默运行 `MicrosoftEdgeWebview2Setup.exe /silent /install` 在技术上可行且不用提权；这是留给 #49 的可选方案（联网时静默安装），不是不选它的理由。
- 静默安装需要联网；隔离网络（运维工具常见）里引导程序同样失败，所以无论如何都需要上面的应用内提示作为兜底。Windows 11 与更新后的 Windows 10 已自带运行时，缺失是少数情况。
- 因此：检测 + 引导 + 干净退出 已覆盖用户可见的问题；是否随安装包捆绑（Evergreen Standalone 离线包，约 170 MB，适合不能联网的客户）留到发布阶段（#49）按分发渠道决定。

CI 的局限：Windows CI 的「无运行时」用 `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` 指向空目录模拟，走的是固定版本目录分支，没有覆盖「注册表里查无」的分支，后者只由实机（w10）覆盖。

验证：`internal/platform` 的单测（假依赖，所有平台）与 Windows 专属测试（真实 `mygo.WebViewAvailable`，用 `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` 指向空目录/最小目录结构）；`internal/archtest` 检查 NSIS 脚本接线；CI 的 Windows 构建用发布产物跑 `--webview-check`（有运行时 → 0，空目录 → 3）；实机：`deploy/windows-lab` 的 `winlab.sh w10 up`（无运行时的 Win10 22H2）的截图与退出码见该 README。

## 13. 需求追踪表

需求条目 → 模块 → Phase → issue。新增或调整需求时同步更新本表。

### 13.1 功能

| 需求条目 | 模块/包 | Phase | Issue |
|---|---|---|---|
| **域连接管理** | | | |
| 多域 | `service/domain`、`store` | 1 | #4 #9 #10 |
| LDAP / LDAPS / StartTLS / GC | `protocol/ldapx`、`netprobe` | 1 | #7 |
| 域账号与 Kerberos | `protocol/kerb`、`ldapx` | 1（TLS 传输）；2（签名/封装、channel binding） | #8 #21 |
| 自动识别 Base DN、域名、目录结构 | `ldapx`（RootDSE）、`service/domain`（Discover） | 1 | #7 #9 |
| 连接测试、状态、错误诊断 | `netprobe`、`ldapx`、`service/domain`、`session` | 1；2（连接池与状态机） | #7 #9 #10 #15 |
| 服务器证书校验：导入 CA、按指纹固定域控证书（负责人新增） | `ldapx`、`service/domain`、`access` | 1（CA）；2（固定） | #7 #9 #60 |
| 凭据加密 | `secret`、`platform` | 1；5（完整化） | #5 #41 |
| **域目录管理** | | | |
| 目录树 | `service/directory`、LDAP Explorer | 2 | #15 #16 |
| 用户/计算机/组/OU 管理 | `service/directory`（`objects*.go`、`password.go`）、`ipc.ObjectService`、`frontend/src/pages/objects/` | 2 | #18 |
| 属性查看与编辑 | `service/directory` | 2 | #16 #17 |
| LDAP Filter 查询 | `service/directory` | 2 | #16 |
| LDIF 导入导出 | `protocol/ldif`（解析/写出）、`service/directory`（`PreviewLDIF`/`ImportLDIF`/`ExportLDIF`，复用 #17 写服务）、`ipc.LdifService` | 2 | #19（已实现：默认试运行、整批高风险确认 + 逐条审计、失败即停并报告已执行/未执行、导出排除敏感属性，多值属性按 `;range=` 续取到完整、不设值数上限，续取轮数超限或服务器中途停止分段则整次中止（`ldap.range.too_many_rounds` / `ldap.range.incomplete`，不留文件，#86）；口令类属性（#87）按高风险追加两级原生确认、仅加密连接，派生口令材料仍拒绝；确认框列出全部高风险记录；预览记下已存在目标的 `objectGUID`/`uSNChanged` 并计入 `planDigest`，执行时作为 `Expect` 交给写服务，不一致则该条以 `directory.write_conflict` 中止，同样是客户端比对、有 #17 行所述的 TOCTOU 窗口（#85）） |
| 信任关系、ACL 查看、GPO 查看 | `service/directory`（LDAP 元数据，#20 已实现，只读）；`protocol/secdesc`（安全描述符解析）；GPO 的 SYSVOL 内容经 `smbx`（未做） | 2；4（SYSVOL 内容） | #20 #32 |
| 写操作权限检查 + 审计 | `access`、`audit` | 1（骨架）；2 | #6 #17 |
| **资产台账** | | | |
| 主机名、FQDN、IP、所属域、OU、OS、版本、最近登录、标签、备注 | `service/asset`、`store` | 3 | #24（已实现：LDAP 增量同步按「搜索前读取的 `highestCommittedUSN`」水位 + DC `invocationId` 校验 + 每次一次 GUID 枚举发现消失；手工设备可认领；每个字段记来源与时间） |
| 在线状态、远程管理服务状态（定时 + 手动探测，§6.4） | `service/asset`、`netprobe`、`protocol/svcprobe` | 3 | #25 |
| 授权管理状态 | `service/asset`、`access` | 3 | #26 |
| 搜索/筛选/分组/收藏/导入导出 | `service/asset`、Computers 页 | 3 | #24（服务与 IPC 已实现：CSV 预览 + 错误行报告 + digest 核对，导出转义 `= + - @`）；页面 #30 |
| 区分 LDAP 计算机对象与实际在线设备 | `service/asset` | 3 | #24（`directory` 与 `probe` 两个独立维度，列表/导出分列）#25 |
| **远程设备管理** | | | |
| 仅授权清单内设备 | `access`、`service/asset` | 3 | #26 |
| WinRM（WinRS） | `protocol/winrm`、`session` | 3 | #23 #27 |
| SSH | `protocol/sshx` | 3 | #28 |
| 交互式终端、PowerShell、系统信息 | `service/remote`、终端 UI | 3 | #29 |
| 进程、服务 | `service/remote` | 4 | #31 |
| 文件浏览与授权传输 | `service/remote`、`protocol/smbx` | 4 | #32 |
| 事件日志 | `service/remote` | 4 | #33 |
| 网络配置、磁盘与资源 | `service/remote` | 4 | #34 |
| **任务中心** | | | |
| 单设备任务、队列、并发限制、实时输出、超时、取消、失败诊断、历史 | `service/task` | 5 | #36 #38 |
| 经审批的多设备任务；批量前展示目标清单和内容并确认 | `service/task`、`access` | 5 | #37 |
| 高风险二次确认 | `access`（原生确认框，§3.1） | 1（安全开关）；2（目录）；4（远程）；5（任务） | #6 #17 #31 #32 #37 #75 |
| **MCP Server** | | | |
| 13 个查询工具，分 `read`/`probe`/`remote-read` 三级，见 §8.4（`list_domains`、`get_domain_info`、`search_ldap`、`list_domain_users`、`list_domain_computers`、`list_domain_groups`、`get_host_info`、`check_management_status`、`list_host_services`、`list_host_processes`、`get_event_logs`、`list_tasks`、`get_task_result`） | `mcpserver` → `service/*` | 6 | #45 |
| `propose_management_task` | `mcpserver`、`service/task` | 6 | #46 |
| AI 默认只读；执行/改文件/改目录需人工审批 | `access`、`mcpserver` | 6 | #44 #46 |

### 13.2 界面

| 需求条目 | 模块 | Phase | Issue |
|---|---|---|---|
| 专业简洁、深浅色、不滥用渐变霓虹 | `docs/design`、`frontend` | 设计；1；2（token 落地） | #14 #3 #62 |
| 界面语言：简体中文 / English，默认简体中文（负责人新增） | `frontend/src/i18n`、`ipc`（错误码） | 1 | #3 #10 |
| 左侧导航 14 项 | `frontend` 外壳 | 1（各页面随 Phase 交付） | #3 |
| 计算机详情多 Tab（Overview、Properties、Terminal、Files、Processes、Services、Event Logs、Task History） | `frontend` | 3 / 4 / 5 | #30 #35 #38 |
| 终端多标签、连接状态、历史、实时输出 | `frontend`、`service/remote` | 3 | #29 |
| MCP Server 页面 | `frontend` | 6 | #47 |

### 13.3 安全

| 需求条目 | 模块/包 | Phase | Issue |
|---|---|---|---|
| RBAC | `access` | 5 | #39 |
| 项目/演练范围隔离 | `access`、`store`（`project_id`） | 1（数据层预留）；5 | #4 #40 |
| 域与设备授权白名单 | `access`、`service/asset` | 3；5 | #26 #40 |
| 凭据加密 | `secret` | 1；5 | #5 #41 |
| 完整审计 | `audit` | 1；5（查询/导出/外发） | #6 #42 |
| 高风险审批（审批人是否须不同于发起人可配置，默认关闭，§3.1） | `access`、`service/task` | 1（配置项）；5 | #6 #9 #37 #39 |
| 只读模式（默认只读；写模式限时，默认 45 分钟） | `access` | 1；2 | #6 #9 #17 |
| TLS（明文 LDAP 默认不发送凭据，§6.2；证书固定，§6.1） | `ldapx`、`winrm` | 1；2；3 | #7 #60 #27 |
| 会话超时与连接回收 | `session`、`access` | 2；3；5 | #15 #27 #39 |
| 防未授权调用（含 MCP） | `cmd/touchad`（导航允许清单）、`frontend/index.html`（CSP）、`access`（原生确认框）、`mcpserver` | 1；6 | #2 #3 #44 |
| 日志脱敏 | `redact` | 1 | #6 |

### 13.4 技术栈与工程要求

| 需求条目 | 落点 | Phase | Issue |
|---|---|---|---|
| Go + MyGo 桌面程序；仅 Windows/macOS | `cmd/touchad`、CI 矩阵 | 1 | #2 #12 |
| web 前端窗口（React + TS + Tailwind + shadcn/ui）；取舍说明 | §2.1、`frontend` | 1 | #3 |
| xterm.js 终端 | `frontend` | 3 | #29 |
| typed IPC 与通道流式代替 REST+WS | `internal/ipc` | 1 | #9 |
| 纯 Go、无 cgo | 依赖选型、CI 检查 | 1 | #12 |
| SQLite 纯 Go 驱动；预留 PostgreSQL | `store` | 1；5 | #4 #43 |
| 协议库选型（LDAP/Kerberos/WinRM/SSH/SMB） | §2、`protocol/*` | 1–4 | #7 #8 #23 #27 #28 #32 |
| MCP SDK | `mcpserver` | 6 | #44 |
| 主密钥在系统钥匙串；禁止明文进库/日志 | `secret`、`redact` | 1 | #5 #6 |
| Docker Compose 仅用于隔离 AD 实验环境 | `deploy/samba-ad`（Windows 侧测试环境见 §11.2，不使用 Docker） | 1；2；3 | #11 #22 #51 |
| 打包：Windows 安装包、macOS app/dmg | `mygo build`、CI | 1；6 | #12 #49 |
| 「API 文档」= IPC 服务/方法清单 + MCP 工具清单 | `docs/ipc.md`、`docs/mcp-tools.md` | 1；6 | #13 #47 |
| 真实协议连接，不得 Mock | 全部（AGENTS.md 工程约定） | 全部 | — |
| 协议层独立接口 | §6 | 1 起 | #7 |
| 统一错误处理与连接状态管理 | §7.2、§3.3 | 1；2 | #9 #15 |
| 单元测试 + 隔离 AD 集成测试；每个模块实测 | §11、ROADMAP 通用门槛 | 全部 | #11 #22 #23 #51 #35 #48 |
| 详细 README 与架构文档；GitHub Issues 管理 | 文档、issue、Project | 0；1；6 | #1 #13 #49 |

### 13.5 Phase 1 实现与文档的偏差、负责人新增决定（2026-11-30）

实现 Phase 1 时遇到的、当时文档未覆盖或与文档不同的点，均已随 PR #53、#54、#56、#57 合并，并在代码与 `docs/ipc.md` 落地。负责人决定的几项已写进正文，这里只留指向，以正文为准。

| 项 | 内容 | 位置 |
|---|---|---|
| 审计表列 | `audit_logs` 增加 `request_id`、`phase`（decision/outcome）两列，判定与结果共享 `request_id`；`result` 取值为 decision→`allowed/denied`、outcome→`ok/error/cancelled`，由表 CHECK 约束 | `internal/store/migrations/*/0001_init.sql` |
| 安全开关存储 | 读写状态、审批人约束等放在 `sec.` 前缀键，通用 `SettingsRepo` 拒绝读写该前缀；Guard 经专用仓储访问 | `internal/store` |
| 默认只读、限时写 | 见 §3.1「写模式限时」 | `internal/access` |
| 审批人约束 | 见 §3.1「审批人是否须不同于发起人」 | `internal/access` |
| 确认只用原生框 | 见 §3.1「风险只有两级」；两级已在 #17 收敛 | `internal/platform/confirm.go` |
| 界面语言 | 见 §10「界面语言」 | `frontend/src/i18n` |
| Samba 靶场签名策略 | Samba 默认 `ldap server require strong auth = yes` 在 TLS 上也拒绝未签名 GSSAPI，go-ldap 的 Kerberos 路径因此在默认 Samba 上不可用；strict 域控用 `allow_sasl_over_tls`（明文拒绝、TLS 放行），lenient 用 `no`。这是 Samba 行为；Windows 上的对照实测已完成（§6.2 末，#51）：`sign` 策略与它一致 | `deploy/samba-ad` |
| StartTLS 诊断 | go-ldap 的 `StartTLS` 用 `%v` 丢掉握手错误类型，诊断对该路径按文本兜底 | `internal/protocol/ldapx/errors.go` |
| CSP 的 `style-src` | 生产构建的 `index.html` 就是基线：`style-src 'self'`，不含 `'unsafe-inline'`（由 `internal/archtest` 的 `TestCSPBaseline*` 守护）；只有 Vite 开发服务器在 dev 时替换 CSP（放宽 HMR 所需的 `connect-src ws://localhost:5173` 与内联样式），不进入构建产物。MyGo 桥接所需 `connect-src` 在 Windows/macOS 实机未测 | `frontend/index.html` |
| 凭据指纹 | 不存储、不返回口令的 SHA-256 之类指纹 | `internal/service/credential` |
| 结果记录的写入 | 写操作经 `Grant.Finish` 写结果记录，写入失败时调用返回错误（动作已生效，但审计不完整要让操作员知道）；连接测试的结果照常返回 | `internal/access/guard.go`，`docs/ipc.md` |
| 钥匙串不可用 | 只拒绝保存凭据，没有「本次会话内存凭据」形态（§8.2） | `internal/service/credential` |
| #17 已补齐的两处差距 | 风险枚举收敛为「普通写 / 高风险」两级；Settings 的「以只读启动」已实现（默认开启，关闭它是高风险动作）。目录写：写前读取 `whenChanged`/`uSNChanged` 做乐观并发，冲突返回 `directory.write_conflict`；敏感属性写入只在审计里记属性名与值个数；`unicodePwd` 在通用属性编辑里被拒绝，只允许经专门的改密流程（#18，LDAPS/StartTLS）；写请求发出后连接断开记 `ldap.write.outcome_unknown`，不自动重试。**乐观并发只是客户端比对**：先读 `whenChanged`/`uSNChanged`，再发写请求，两者之间有约一个往返的 TOCTOU 窗口，LDAP 没有「仅当未变」的服务端前置条件；`uSNChanged` 是每台域控各自的序号，未复制到当前 DC 的他处修改看不到，所以它只能拦住大多数「别人刚改过」，不是事务保证。**高风险目录写（原生确认）**：删除（一律确认）、移动/改名特权对象、修改命名上下文根对象本身（口令/锁定策略、`ms-DS-MachineAccountQuota` 等），以及修改下列属性：`userAccountControl`、特权组 `member`（含 RID 512/516/517/518/519/520/544 等）、`adminCount`、`nTSecurityDescriptor`、`msDS-AllowedToActOnBehalfOfOtherIdentity`、`msDS-AllowedToDelegateTo`、`servicePrincipalName`、`sIDHistory`、`gPLink`/`gPCFileSysPath`、`dNSHostName`、`userPrincipalName`（仅修改已有对象，新建时设置不升级）、`msDS-GroupMSAMembership`、`groupType`、`msDS-HostServiceAccount`、`userParameters`、`profilePath`/`homeDirectory` 等；`systemFlags` 带 `DISALLOW_DELETE/MOVE/RENAME` 的对象与域控计算机账户对应操作也算高风险。`member` 只对「当前已是特权组」的条目判定，`adminCount`/AdminSDHolder 传播（SDProp）带来的间接特权不在静态清单内，已知不覆盖。属性名不接受数字 OID 与 `;options` 写法（校验层直接拒绝），因此不能借别名绕过清单。**结果审计写失败**：动作已生效但结果记录没写进去时，`WriteResult.auditFailed=true`（不是错误返回），界面明确提示「写入已执行、审计不完整」，避免用户重复写；意图（decision）审计写失败则不写入。启动时「以只读启动」遇审计写失败按 fail-closed 先落只读再报错。**确认之后再判一次 Guard**：原生确认框没有超时，挂着期间写模式可能到期，所以确认之后、发 LDAP 请求之前 Guard 再判一次只读/到期/域只读，不满足则拒绝并写判定记录 | `internal/access/actions.go`，`internal/service/directory/write.go`，`internal/ipc/directory_write.go` |
| 主题 token 与原生窗口外观（#62） | 设计系统 token 已落地，主题切换经 `mygo.Theme.SetSource` 同步原生窗口外观；窗口仍用系统原生标题栏，未实现设计稿 §7 的 hiddenInset 自绘标题栏（Windows/macOS 实机无法在 CI 验证，留待负责人决定）；原生外观同步与原生确认框英文文案未在 Windows/macOS 实机验证 | `frontend/src/styles/`，`internal/platform/uiprefs.go`，`internal/platform/confirm_i18n.go` |

## 14. 风险与待决事项

| 项 | 说明 | 处理 / 需要的决定 |
|---|---|---|
| Windows 域用例不在 CI 里 | 方案已定（§11.2）：非域用例在 CI `windows-latest` 本机每个 PR 跑；域用例只能在本机实验环境（#51）手动跑，存在漏跑与评估版到期的风险 | PR 必须贴 `winlab` 输出或明说未跑；每个 Phase 收口（#35 #48）在本机实验环境全量跑一遍；到期用脚本重建 |
| PSRP 方案 | Go 生态缺乏成熟完整的 PSRP 库（`go-psrp` 单维护者、无 tag、不满足传输安全约定） | **已由负责人确认（2026-12-01，#23）**方案③：WinRS + JSON，终端走 OpenSSH（§6.3），传输层自有、可后续接 `go-psrpcore` |
| Kerberos 的 channel binding 与明文 389 | #21 已实现 gokrb5 路径的 tls-server-end-point 通道绑定与 AP-REP 校验、SSPI 协议层；明文 389 的 SASL 签名/封装**不做**（§6.2）；Windows 实机结果待验证 | Kerberos 限定 TLS，明文默认拒绝；通道绑定取不到即失败、不回退；待决项见下 |
| 证书固定：首次信任与轮换 | 首次固定是 TOFU，取指纹的那次握手可能已被截获；域控换密钥后，已固定的连接全部失败，操作员可能不核对就直接替换 pin | 原生确认框要求把指纹与域控上看到的带外核对；诊断并排显示新旧指纹；设置与替换都是高风险动作并写审计（记录指纹，可事后复核）；同密钥换发不受影响；到期前 30 天提示；支持备用 pin（§6.1，#60） |
| 没有证书的域控 | 不提供 LDAPS/StartTLS，只能走明文 389 | 默认拒绝；需显式开启「允许明文绑定」（高风险，§6.2）；#21 结论：不做签名/封装，诊断引导签发证书 |
| Kerberos 通道绑定取不到时是否允许回退（#21 待决） | TLS 上叶证书签名算法没有哈希（如 Ed25519）或会话没有对端证书时，现在**直接失败**（`ldap.kerberos.channel_binding_unavailable`）。回退到「不带通道绑定」可以连上这类域控，但会让 `LdapEnforceChannelBinding` 的保护变成可被中间人利用的静默降级 | 默认失败；若负责人要允许，应做成按域、需 Guard + 原生确认的显式高风险开关，不是默认行为 |
| `AuthKerberosSSPI` 是否接入界面（#21 待决） | 协议层已实现（仅 Windows 构建，当前登录用户，带通道绑定）。接入需要放宽 `domains.auth_type` 的 CHECK（迁移）、仅 Windows 显示的界面项，以及说明 Guard/审计里的「操作员」与「当前登录用户」是两个身份 | 未接入；**需负责人决定**是否值得（它的唯一优势是不需要在 TouchAD 里保存口令） |
| WinRM 的 Kerberos/NTLM 消息级加密是否自写（#27 待决） | 现用 `masterzen/winrm`：Kerberos 的 OperationTimeout Fault 解不开（靠重建上下文绕过）、同一连接串行、盐非默认账号取不到票据（`AssumePreAuthentication(true)` 写死）、不支持 ccache。自写 GSS Wrap/Unwrap 能一并解决，但属自写密码学封装，测试与评审面大 | 暂不做，已有诊断码与 winlab 回归覆盖；若盐问题或并发在真实环境成为阻碍，另开 issue 并经密码学评审 |
| 明文 389 的 SASL 签名/封装（#21 待决） | 已定为「不做」（§6.2）：自写传输层密码学、只服务无证书域控、测试面大 | 默认不做；若将来有「无证书且不能放宽签名要求」的真实需求，可用 `net.Conn` 包装实现（不需 fork），需单独 issue 与密码学评审，且不改变规则 1 |
| Windows 域控上的通道绑定与 AP-REP 实测（#21 待验证） | 单测与 Samba 集成已通过，但 Samba 不校验通道绑定，Windows 行为（`LdapEnforceChannelBinding=1/2`、SSPI）尚未实测 | 待 `deploy/windows-lab` 重建后跑 `-tags winlab` 并回填 §6.2 的「待实机验证清单」 |
| 开源许可证 | 已决定 Apache-2.0（`LICENSE`，版权人 tzf1003，2026） | 已解决 |
| 本地多操作者 | 桌面单机程序是否需要多个本地操作者与双人审批 | **需负责人决定**；默认方案见 §3.2，在 #39 落地 |
| PostgreSQL | 桌面程序是否真的需要 PostgreSQL 实现 | 默认按需求在 P5（#43）实现并通过一致性测试；负责人可决定延后 |
| 代码签名/公证证书 | 未签名产物在 macOS/Windows 有系统拦截提示，macOS 钥匙串会重复询问 | **需负责人提供**证书（Apple Developer ID、Windows 代码签名），#49 |
| Windows/macOS 实机验证 | 开发环境是 Linux；窗口、钥匙串、安装包行为靠 CI 产物验证 | 需负责人在实机抽检各 Phase 产物 |
| MyGo 版本年轻（v0.x） | API 可能变动 | 固定版本；升级单独 PR；`mygo` 导入面收敛在三个包（§3） |
| WebView2 运行时（Win10） | 缺少运行时则无法显示页面。MyGo 的 NSIS 安装包不引导安装 WebView2，缺失时首个窗口启动报「Microsoft Edge WebView2 Runtime is not installed」；CI 的 `windows-latest` 预装了运行时，无法复现 | 已处理（#71，§12.4）：启动前检测并原生提示、退出码 3，安装包结束时引导；是否捆绑离线运行时留到 #49 |
| 本机审计防篡改 | 本机管理员可改库 | 哈希链仅可检测；P5 支持外发（#42） |
