# TouchAD UI 设计说明 v1

本文说明 TouchAD 桌面端 v1 设计稿的信息架构、各屏内容、关键交互和设计取舍。

- 可交互静态稿：[`design/mockups/`](../../design/mockups/)，从 `index.html` 进入。
- 截图：[`design/screenshots/`](../../design/screenshots/)，35 屏，每屏深色、浅色各一张，共 70 张，尺寸 1440 × 900。
- 视觉与组件规范、Tailwind / shadcn token：[`DESIGN-SYSTEM.md`](./DESIGN-SYSTEM.md)。

稿子里的所有域名、主机、账号、任务都是虚构的示例数据（`corp.example`、`emea.corp.example`、`lab.example`），没有接任何真实数据。稿子的界面文案是英文；产品提供简体中文和英文两种界面，默认简体中文（见第 6 节）。

## 1. 怎么看稿子

```sh
# 直接看：用浏览器打开，无需构建和联网
open design/mockups/index.html

# 修改后重新构建和截图
cd design/mockups
npm ci
npm run build      # 生成 assets/app.css 和 assets/icons.js
npm run shots      # 用本机 Chrome 重新生成 design/screenshots/*.png
```

`index.html` 列出全部屏幕。顶部三个开关（浅色 / 深色、macOS / Windows、只读 / 写模式）对之后打开的每一屏生效。进入某一屏后，右下角有同样的开关。也可以直接用 URL 参数：`?theme=dark&platform=win&mode=ro&view=terminal&dialog=risk`。

稿子能点的范围：侧栏导航、Tab 和视图切换、对话框的开关、主题 / 平台 / 模式切换、全局搜索（`⌘K` 或 `Ctrl K`）、项目切换、高风险确认框里的输入校验。表格排序、筛选、真实的表单提交没有实现。

## 2. 信息架构

```
标题栏   侧栏开关 · 项目 / 域切换 · 全局搜索 · 只读或写模式 · 待审批 · 运行中任务 · 主题 · 操作者
侧栏     Overview
         DIRECTORY    Domains · LDAP Explorer · Users · Computers · Groups ·
                      Organizational Units · Group Policies
         OPERATIONS   Remote Management · Tasks · Credentials
         GOVERNANCE   Audit Logs · MCP Server
         （底部）      Settings
状态栏   域控制器与延迟 · 绑定身份 · 项目范围与到期日 ‖ 任务计数 · MCP 状态 · 审计状态 · 版本
```

14 个导航项按“看目录 → 动手操作 → 事后追溯”分成三组，这也是一次运维或演练工作的顺序。

三个全局概念贯穿所有屏幕：

| 概念 | 在哪里 | 说明 |
|---|---|---|
| **项目（Project）** | 标题栏左侧 | 一次演练或一项运维工作。它带着授权范围（哪些域、哪些 OU）、有效期和授权单号。切换项目会切换可见的域、凭据和任务。范围之外的对象能看到，但远程操作被拦截 |
| **只读 / 写模式** | 标题栏右侧 | 默认只读。关闭只读是高风险动作，由系统原生确认框确认并写入审计。稿子给写模式加了时限（45 分钟，可延长），到时自动回到只读 |
| **来源** | 审计、审批、MCP | 每个操作都标明是谁发起的：操作者、AI 代理（紫色）、系统 |

对象的导航层级是“列表 → 详情”：Computers 列表点一行进入计算机详情（8 个 Tab）。Users、Groups 等同理。Tasks 和 Audit Logs 用“列表 + 右侧详情栏”，因为这两处需要一边看列表一边看内容。

## 3. 各屏说明

### 3.1 整体框架

![macOS，只读模式](../../design/screenshots/01-shell-macos-readonly-light.png)

| 截图 | 内容 |
|---|---|
| `01-shell-macos-readonly` | macOS 标题栏（左侧交通灯）与只读模式：写操作按钮全部置灰 |
| `01-shell-windows` | Windows 标题栏：左侧应用标识，右侧原生的最小化、最大化、关闭 |
| `01-shell-global-search` | 全局搜索：结果按 Computers、Users、Groups、Tasks、Actions 分组；以 `(` 开头时按 LDAP Filter 执行；搜索的是本地缓存的目录，并注明缓存时间 |
| `01-shell-scope-switcher` | 项目与域切换：显示每个项目的范围、有效期和域连接状态 |

- 标题栏是页面自己画的（MyGo `TitleBarStyle: hiddenInset`），窗口按钮由系统绘制。两个平台的差别只在两端留白和应用标识，中间的内容完全一样。
- 只读标识是中性灰的锁形芯片；写模式是琥珀色芯片加倒计时。只读是常态，不用警告色。
- 状态栏始终显示当前连的是哪台域控制器、用的是哪个身份。这两件事出错的代价最高，所以不藏在菜单里。
- 当前域的连接带有传输安全例外（允许明文绑定，或跳过证书校验）时，标题栏下方出现一条红色通栏警示，在这个域的**每一页**都显示，不能关闭；域切换器里的域名和状态栏的连接项同时变红。见 3.3。

### 3.2 Overview

`02-overview`

- 顶部一行数字：域、资产总数、在线 / 离线、可管理设备、待审批。在线和可管理各带一条细的分段条，说明构成。
- 中部：最近任务（状态、进度、目标数）和待审批列表。
- 下部：按域的资产分布（Assets by domain），以及过去 24 小时的审计摘要（目录写入数、远程命令数、凭据使用数、MCP 工具调用数、被拒绝数），并列出最近被拦截的操作和原因。
- “资产总数”是目录里的数量，“在线”是探测到的数量，两者分开写，不合并成一个百分比。

### 3.3 Domains

`03-domains`、`03-domains-connection-form`、`03-domains-connection-diagnostics`、`03-domains-plaintext-refused`、`03-domains-transport-exceptions`、`03-domains-connection-plaintext-allowed`

![连接测试失败时的分阶段诊断](../../design/screenshots/03-domains-connection-diagnostics-dark.png)

- 列表：每个连接一行，列为 Connection（域名、用途、域控制器和端口）、Protocol（LDAP / LDAPS / StartTLS / GC）、Bind（绑定方式和身份）、Status（状态和延迟）、Last sync。同一个域的主连接和 Global Catalog 连接各占一行。选中一行后，右侧显示 Base DN、林、NetBIOS 名、功能级别、域控制器数量等。
- 新建 / 编辑表单：左边填写，右边显示测试结果。服务器可以手填，也可以通过 DNS SRV 记录发现。协议四选一，每个选项写明端口和加密方式。绑定方式是简单绑定或 Kerberos（GSSAPI）。Base DN 默认从 rootDSE 的 `defaultNamingContext` 读取，界面标明它是“从 rootDSE 检测到的”还是“从服务器名猜的”，可以重新检测，也可以手动覆盖。
- 连接测试分阶段逐个给出结果和耗时：**DNS → TCP → TLS → Bind → Directory**（用 Kerberos 时在 Bind 之前多一个 Kerberos 阶段），与 `ARCHITECTURE.md` §6.5 的阶段模型一致。失败时停在出错的阶段，后面的阶段标为未执行；连接本身没有 TLS 时，TLS 阶段显示为跳过，诊断文字不会说“TLS 通过”。
- 失败阶段下面有一张诊断卡：原始错误、可能的原因、可以尝试的修复动作。稿子里的示例停在 TLS 阶段：服务器证书由内部 CA 签发，不在本机信任库里（`x509: certificate signed by unknown authority`）。给出的两条出路是导入 CA 证书，或按指纹固定这张证书。诊断不建议跳过证书校验。

**明文 LDAP：默认拒绝**（`03-domains-plaintext-refused`）

![明文绑定被客户端拒绝](../../design/screenshots/03-domains-plaintext-refused-light.png)

`ARCHITECTURE.md` §6.2 规定：明文 LDAP 上默认不发送任何凭据，客户端在发出绑定之前就拒绝。稿子里的 `lab.example` 画的就是这种情况：

- 列表里这一行是 `:389`、“LDAP · no TLS”，状态是“Bind refused · nothing sent”。下面的提示条给出错误码 `ldap.bind.plaintext_refused`，并说明 DNS 和 TCP 通过、这条连接没有 TLS 阶段、凭据没有离开本机。
- 连接测试停在 Bind 阶段。诊断卡的标题是“TouchAD did not send the credential”，出路是两个按钮：改用 StartTLS，或改用 LDAPS。这里不提供“允许明文”的快捷按钮，那个开关只在表单的传输安全区里。
- 这是客户端的拒绝，不是服务器返回的错误。界面上不出现任何服务器结果码，因为请求没有发出去。

**传输安全例外：显式允许之后的样子**（`03-domains-transport-exceptions`、`03-domains-connection-plaintext-allowed`）

![传输安全例外](../../design/screenshots/03-domains-transport-exceptions-dark.png)

“允许明文绑定”和“不校验服务器证书”是每个域连接上的两个高风险开关。

- **在哪里开**：连接表单里单独的一块“Transport security”，两个开关都带“High risk”徽标，下面写明：打开要经系统原生确认框并写入审计，打开后这个域的每一页都有警示；关掉立即生效。它们走 `DomainService.Update` 的专用降级字段，不是普通设置（§3.1）。
- **开了之后在哪里看得到**：
  1. 域连接列表：Protocol 列写“LDAP · plaintext allowed”或“LDAPS · certificate not verified”，红色；筛选条里多一项“Exceptions”带计数；列表上方有一条汇总提示。
  2. 域详情栏：顶部是 `role="alert"` 的警示卡，写明是谁在什么时候允许的，带审计记录链接和“Turn off”。
  3. 标题栏下方的通栏警示（3.1），在这个域的所有页面上都有。
  4. 域切换器和状态栏里这个域标红。
- **开了之后的连接测试**：TLS 阶段显示跳过，Bind 阶段是警告而不是成功，并写明每次明文绑定在审计里都记为 `risk=high`。稿子里这条连接用 Kerberos，因为架构建议明文连接上用 Kerberos，口令本身不上线路；同时提示这种组合没有签名和封装，域控制器要求签名时会以 `strongAuthRequired`（结果码 8）失败。

### 3.4 LDAP Explorer

`04-ldap-explorer`、`04-ldap-explorer-ldif-import`

- 三栏：目录树（懒加载，显示子对象数量）、结果列表、对象属性表。
- 上方是 LDAP Filter 查询栏，带 Base DN、Scope（Base / One level / Subtree）、返回属性的选择。Filter 带语法高亮和校验结果，下面用一句白话复述它的含义（“Reads as: …”），旁边是常用查询的快捷入口。语法错误的样子见状态样例。
- 属性表可编辑。修改不立即提交，先进入底部的“待提交变更”区，用 LDIF diff 的形式显示将要发送的内容，确认后一次提交。这样多值属性和连带修改能在提交前看清。
- 属性值按语法显示：时间戳转成可读时间并保留原值，`userAccountControl` 拆成标志位。`lastLogonTimestamp` 这类有复制延迟的属性，在值旁边注明误差范围。
- LDIF 导入是一个对话框。文件先在本地解析和检查：顶部是新增、修改、删除、无法导入各多少条；下面逐条列出检查结果，有问题的排在前面（已存在将跳过、删除需要审批、在连接的 Base DN 之外、未知属性）。选项有：先试运行、跳过检查失败的记录、遇到第一个服务器错误就停止、保存回滚用的 LDIF。按钮是“Start dry run”，导入本身作为任务执行。
- 导出入口有两个：页头的“Export LDIF”和结果列表的“Export results”。

### 3.5 Computers

`05-computers`、`05-computers-grouped-selection`

![Computers 资产台账](../../design/screenshots/05-computers-light.png)

- 表头分两层，把列归到三个来源下：**Directory**（Host、IP address、Domain · OU、Operating system、Last logon · Account，标注“AD 里记录的，可能过时”）、**Observed**（Network、Remote mgmt，标注上次探测时间）、**TouchAD**（Tags、Authorisation）。用户一眼能知道一个值是目录里写的还是实际探测到的。FQDN 放在主机名单元格的第二行。
- 在线状态有三种：Online、Offline、Directory only（空心点）。“Directory only”表示目录里有账号但从未连上过，这在老旧域里很常见，不能和“离线”混为一谈。
- 远程管理服务状态按通道分别显示（稿子里是 WinRM 和 SSH），不是一个笼统的“可管理”。
- 授权状态列：In scope、Out of scope、Needs approval。范围外的行可以看，不能选来执行远程任务。
- 工具条：按 OS、账号状态、网络状态、远程管理的下拉筛选，分组方式（None / OU / Domain / OS），收藏（Favourites）和保存视图（Save view）。
- 选中多行后出现批量操作条，显示选中数量，并按在线、离线、仅目录拆开，说明远程操作会跳过哪些。从这里进入批量确认页。

### 3.6 计算机详情

`06-computer-overview`、`-properties`、`-terminal`、`-files`、`-processes`、`-services`、`-event-logs`、`-task-history`

![Terminal](../../design/screenshots/06-computer-terminal-dark.png)

对象头部固定在所有 Tab 上方：主机名、在线状态、可用的远程通道、授权状态、标签，以及 Probe、Open terminal、Run task 三个动作。

| Tab | 内容 |
|---|---|
| Overview | 三张卡片并排：Directory（目录里的属性）、Observed（24 小时可达性条、逐端口探测结果）、Authorisation（这台机器上允许什么、哪些是高风险要经系统确认框、禁止什么）。下面是实时清单和最近活动 |
| Properties | 左侧分节导航；General、Account control、Member of、LAPS。LAPS 密码默认遮蔽。按钮是“Reveal…”，旁边标明“System dialog”：查看要经系统确认框、限时 30 秒、写入审计；值不缓存在前端，离开页面即清除；不进导出，也不出现在 MCP 结果里。LDAP Explorer 里同一个属性的写法相同 |
| **Terminal** | 见下 |
| **Files** | 路径栏、目录树、文件表格、底部的传输队列（进度、速度、SHA-256）。示例里有一个被暂扣的上传：它会覆盖 `C:\Windows\Temp` 里已有的文件，属于高风险，在审批里排队（A-0411） |
| **Processes** | 进程表（名称、PID、用户、会话、CPU、内存、线程、启动时间、签名、映像路径），列表 / 树形切换，自动刷新；结束进程是高风险，经系统确认框 |
| **Services** | 服务表加右侧详情栏（登录身份、可执行文件、依赖和被依赖、失败时的动作、最近变更）。停止或禁用服务是高风险，经系统确认框；启动和重启是普通写操作 |
| Event Logs | 日志通道、级别、事件 ID 筛选；下方是事件详情 |
| Task History | 这台机器上执行过的所有任务，可跳到任务和审计记录 |

**Terminal 的设计：**

- 终端面板始终是深色，不随主题变化。
- 会话标签页在终端上方，每个标签显示 shell 类型和登录身份。已结束的会话保留为只读标签，可以回看输出。
- 标签页下面一行是连接状态：通道和端口（WinRM 5986）、认证方式、延迟、会话时长，以及“Recording”录制标识。所有会话都被录制，这一点始终可见。
- 右侧面板有 History、Snippets、Variables 三个页签。History 列出命令、时间和结果，可以搜索本次和以往的会话。回车把选中的命令填入提示符，不直接执行。
- 输入的命令如果匹配高风险模式（示例是 `Restart-Computer -Force`），不会发送。暂扣提示是**应用画的浮层，在终端缓冲区之外**：它盖在终端下沿，用应用的浮层底色和边框，不用终端的颜色和等宽字符画框。原因是远端输出可以在终端里打印任何字符，如果提示画在缓冲区里，主机就能伪造一个“已拦截”或“已批准”的框。浮层显示被扣下的命令、“High risk”徽标和“没有任何内容发到主机”，三个动作是：Confirm in system dialog…、Edit、Drop（Esc）。浮层打开期间终端不接收输入。右侧 History 里这一条标为“not sent”。
- 主机离线时（`09-states-offline-host`），已有的输出保留。状态行显示断开原因和自动重试的次数与倒计时，面板上显示断开时间、会话保留多久，以及“Reconnect now”和“Close session”。

### 3.7 Tasks

`07-tasks`、`07-tasks-batch-confirm`、`07-tasks-high-risk-confirm`、`07-tasks-approvals`

- **Queue**：左边是任务表（任务号、动作、目标数、进度、发起人、状态），右边是选中任务的详情：分段进度条（成功、失败、运行中、排队、跳过）、逐目标的结果列表、实时输出。
- **批量确认页、高风险确认框、审批**：见第 4 节。
- Tab 上还有 Scheduled、Templates、History 三项，v1 没有单独画，结构与 Queue 相同。

### 3.8 Audit Logs、Credentials、MCP Server、Settings

`08-audit-logs`、`08-credentials`、`08-mcp-server`、`08-settings`

**Audit Logs**

- 顶部显示哈希链校验状态和记录总数。审计记录只追加，每条带上一条的哈希。
- 摘要条：今日记录数、写操作、高风险、被拒绝或拦截、AI 代理发起。
- 表格：时间、操作者、动作、目标、结果、通道。AI 代理发起的记录用紫色标出操作者。
- 右侧是记录详情：谁、以什么身份、对什么、经由什么、属于哪个项目、适用哪条范围规则、怎么确认的；实际发送的内容；结果的前后对比；关联记录；完整性信息。

**Credentials**

- 凭据加密后存在本机，主密钥在系统钥匙串里（`ARCHITECTURE.md` §8.2）。已保存的密文**只能写入，不能查看或复制**，对任何人都一样（明文不经 IPC 返回）。丢了就替换。
- 密码列是固定长度的遮蔽符（不泄露长度），下面一行是**版本号和上次替换的日期**（例如“v3 · replaced 12 Nov”）。界面不显示任何由密文推导出来的东西：没有哈希，没有指纹。原因：对口令做哈希得到的值可以离线猜解，还会暴露两条凭据的口令是否相同。区分两条凭据靠名称、身份、版本和日期。
- 证书类凭据显示的是公开证书的序列号，私钥同样不显示。
- 详情栏：版本与替换日期、保存方式、添加人、密码年龄；底部是 Test、Replace secret、Delete。
- `lab.example` 的绑定账号显示“Never sent”：因为那条连接没有 TLS，凭据从未发出过。
- 每条凭据可以限定用途（LDAP、WinRM、SMB）和可用范围。“允许 AI 代理任务使用”默认关闭。

**MCP Server**

![MCP Server](../../design/screenshots/08-mcp-server-dark.png)

- 顶部是服务开关和监听地址，只监听本机回环地址。
- 三条策略用一行说清：读操作直接执行；写操作只能变成提议，由人在系统确认框里批准；直接执行、密文与敏感属性、终端、文件内容永远不提供。
- 工具清单与 `ARCHITECTURE.md` §8.4 一致，共 14 个，按四档分组：**Read**（9 个，只读本地库和 LDAP）、**Probe**（1 个，只探测端口和协议握手）、**Remote read**（3 个，登录主机执行固定的内置查询，要对某个令牌单独允许后才可用）、**Propose**（1 个，`propose_management_task`，只生成待审批的提议）。清单是目录，**没有开关**：每行是访问级别徽标、今日调用次数，以及对当前选中的令牌是“Allowed”还是“Off for this token”。没有任何直接执行类工具。
- 右侧：待审批的 AI 提议（点 Review 跳到审批页）、最近的决定、客户端令牌、限额（代理使用的凭据、每分钟调用数、每次返回的对象数、提议的过期时间）。
- **Remote read 按令牌设置**（§8.4）：三个开关在令牌详情里（“Remote read for this token · 1 of 3 allowed”），不在工具清单上。允许一项要经系统确认框，关掉立即生效。
- 令牌只在创建时显示一次，TouchAD 只保存它的哈希，所以界面上不显示令牌的任何片段，只显示创建日期。
- 截图画的是服务运行中的样子。服务默认关闭，启动它本身是高风险动作，走系统确认框。

**Settings**

- 左侧分节导航，v1 画了 Appearance 和 Safety and approvals 两节。
- Appearance：主题（跟随系统、浅色、深色）、语言（简体中文 / English，默认简体中文）、表格密度（28 / 32 / 40px）。这三项就是 `SettingsService.Set` 白名单里的普通设置，改了立即生效。
- Safety and approvals：这一节**不能自己放宽任何安全项**，顶部有一句话说明。规则是收紧立即生效，放宽要经系统原生确认框并写入审计，走各自的专用方法（§3.1），不走普通设置接口。所以这里没有可以直接拨动的开关：
  - Start in read-only mode：显示当前状态“On”，旁边是“Turn off…”按钮和“System dialog”标记。
  - Write mode time limit：45 分钟。改短立即生效，改长经系统确认框。
  - High-risk confirmation：系统确认框，每次都问。内置，不可改。
  - Approver must differ from requester：按项目设置。关闭即单操作者模式，本人在系统确认框里确认自己的任务。放宽（关闭）经系统确认框。
  - Writes proposed by an AI agent：始终需要人确认。内置，不可改。
  - 风险等级表：**只读**，标题写明“Defined by TouchAD · shown for reference, not editable”。等级由 Go 定义，页面只展示。列为 Action、Risk、Write mode、System dialog、Second operator。没有 Reset 按钮。

### 3.9 状态样例

`09-states`（整页长图）、`09-states-offline-host`

![状态样例](../../design/screenshots/09-states-light.png)

`states.html` 把各种状态集中在一页，分六组，共 18 个样例：

| 组 | 样例 | 规则 |
|---|---|---|
| Empty | 首次使用、筛选无结果、“空是好事”（没有待审批） | 说明为什么是空的，给出唯一一个能填上它的动作 |
| Loading | 骨架屏、分页查询进度、分阶段连接 | 结构已知用骨架；总量已知用真实进度；连接类操作列出阶段 |
| Error | 输入错误、面板加载失败、部分失败 | 先说白话原因，再给原始错误码，并且总要说明有没有改动任何东西 |
| Offline and stale | 域控制器不可达、主机离线、目录里有但从未见过 | 继续显示已知数据，标明它的时间 |
| Not allowed | 只读模式、项目范围之外、目录权限不足 | 说明是哪一层拒绝的，因为三层的解决办法不同 |
| Session and feedback | 凭据过期、Toast、意外错误 | 过期是预期内的事，语气平静；Toast 只做确认，错误的唯一副本不放在 Toast 里 |

“Not allowed”这一组最重要。同样是“不能做”，原因可能是应用处于只读模式（自己可以打开）、对象在项目范围之外（需要改授权，界面里不能绕过）、目录本身拒绝（换凭据或找域管理员）。三种情况用不同的图标、不同的文案和不同的出路。

### 3.10 不单独出稿的屏幕

Users、Groups、Organizational Units、Group Policies、Remote Management 在导航里，但不出设计稿（负责人已决定，见第 6 节）。稿子里点进去是 `planned.html`，列出每一屏包含的内容和它复用的已有模式。这几屏都用 v1 已定义的组件实现，不需要新组件；实现时遇到设计系统没有覆盖的情况，先在对应 issue 里提出。

## 4. 关键交互

### 4.1 风险分级

风险只有两级，与 `ARCHITECTURE.md` §3.1 一致。等级由 Go 侧定义，界面只展示，不能修改（Settings 里的风险表是只读的）。

| 等级 | 示例 | 写模式 | 系统确认框 | 第二人审批 |
|---|---|---|---|---|
| 读（不是写操作） | 读目录、探测主机、读进程、服务和日志 | 否 | 否 | 否 |
| 普通写（Standard） | 改属性、移动对象、增删组成员；启动服务、上传新文件、新建目录 | 是 | 否 | 否 |
| 高风险（High） | 结束进程、停止或禁用服务、删除或覆盖文件；禁用 / 删除账号、重置密码；重启 / 关机；改 GPO 链接；终端里匹配高风险模式的命令 | 是 | 是，每次 | 项目开启时需要 |

另外两条规则叠加在上面：

- 多设备任务都要先过目标清单确认页（4.2），不论等级。
- AI 代理经 MCP 发起的任何写操作都只是提议，必须由人批准，这一条不能关闭。

界面上只出现一种风险徽标：红色的“High risk”。普通写不带徽标。

### 4.2 批量任务的目标清单确认

![批量确认](../../design/screenshots/07-tasks-batch-confirm-light.png)

三步：**Action → Confirm targets → Confirm and run**。

1. 左栏是任务定义：动作和实际要执行的命令、执行身份、执行顺序（先一台金丝雀，等它恢复，再每批 4 台）、失败到什么程度就停止。
2. 右边是目标表。顶部一句话给出结论：“选中的 38 台里有 22 台会被重启”。下面的分段条和图例解释剩下的 16 台去了哪里：有用户登录而跳过、离线而跳过、在范围之外被排除、没有 WinRM 无法执行。
3. 表格每一行最后一列是“如果你确认会发生什么”：Restart、Skip（附原因）、Excluded、Cannot run。

设计要点：

- **清单在确认时冻结。** 目标来自 Computers 里的一次筛选。确认之后，即使有新机器符合筛选条件也不会加入。左栏底部写明了清单的来源和这条规则。
- **不可执行的目标留在清单里并说明原因**，不是悄悄丢掉。它们会带着原因进入任务记录。
- **值得注意的目标单独提示。** 示例里有一台是服务器，页面在图例旁边标出来，并在后面的确认框里再说一次。
- 按钮文案带数字：“Continue with 22 computers”，不是“Next”。
- 这一页不要求输入任何确认文字。它的作用是让操作员看清楚清单；确认本身发生在系统确认框里（4.3）。

### 4.3 高风险二次确认

高风险确认只用系统原生确认框，页面里没有输入确认（负责人已决定，见第 6 节）。流程分两步，第一步在页面里，第二步由操作系统绘制。

**第一步：页面里的审阅。** 它不是确认，只是让操作员在系统确认框弹出之前看到完整的内容。

![高风险操作审阅](../../design/screenshots/07-tasks-high-risk-confirm-dark.png)

- 标题带具体数量和域名：“Review: restart 22 computers in corp.example”。
- 三个数字格：会重启多少、不会碰多少、执行顺序。
- 后果用完整的句子列出，包括不可撤销的部分和可以取消的部分。
- **必填理由。** 它会写进审计记录，也会显示给审批人。
- “What happens next”列出接下来的三步：本人在系统确认框里确认；第二位操作员在他自己的系统确认框里批准（请求 4 小时后过期；单操作者模式下跳过这一步）；任务运行前重新解析目标，清单变了就退回这里。
- 初始焦点在 Cancel 上。红色按钮的文案是“Continue to system confirmation…”，省略号表示后面还有一步，点它本身不执行任何东西。

**第二步：系统原生确认框。** 由 Go 侧的 `access.Confirmer` 弹出，页面脚本不能代替操作员点击。

![系统确认框（macOS）](../../design/screenshots/07-tasks-system-confirm-light.png)

- 稿子里这张图只是系统确认框的示意，方便评审整个流程。它不是页面组件，实现时不要用 HTML 画；样式由操作系统决定，macOS 和 Windows 各一张（`07-tasks-system-confirm`、`07-tasks-system-confirm-windows`）。
- 文案由 Go 根据请求生成，按纯文本显示：一句带数量的问句、域和项目、后果、发起人、接下来是否送审批。措辞与页面审阅那一步的结论一致，操作员靠它核对。
- 默认按钮和 Esc 都是取消。
- **例外：写口令类属性一律两级确认。** 单账号改密/重置口令、新建用户的初始口令、计算机账号口令、LDIF 导入里的口令类属性，系统确认框连弹两次，标题带“(1/2)”“(2/2)”：第一级是该动作原本的高风险确认，第二级强调“这不可撤销”并再次列出对象与属性名，两级文案都由 Go 生成、按纯文本显示，任何一级里都不出现口令值。任一级取消即不写入；两级之间写模式到期或被切回只读，同样不写入。页面里不做第二次输入确认，只按“Continue to system confirmation…”进入第一级。
- 第二个按钮的文案随模式变化：需要第二人审批时是“Request approval”，单操作者模式下是动作本身（“Restart”）。

### 4.4 审批流

![审批](../../design/screenshots/07-tasks-approvals-light.png)

左边的列表分三个页签：等我决定的、我发起的、已决定的。每一项显示风险等级、来源（AI 提议用紫色徽标）、过期倒计时。

右边是详情，示例是 AI 代理提议的“禁用 12 个过期计算机账号”：

- **流程条**：Proposed → Policy check → Human approval → Run → Audit record，标出现在走到哪一步。
- **代理给出的理由**放在紫色提示条里，并注明这段文字按代理写的原样显示，TouchAD 没有核实。
- **确切的变更**：TouchAD 将要发送的 LDIF，以 diff 形式显示。审批人批准的是这段内容，不是代理的描述。
- **目标在审批时重新解析。** 表格显示每个对象现在的状态，并标出与提议时不同的地方。示例里 12 个目标有 2 个发生了变化（一台 3 天前有人登录，一台被移到了别的 OU），这两个默认取消勾选。
- 右栏解释为什么需要审批，并列出代理的上下文：哪个客户端、用了哪个工具、这次会话里之前读过什么、历史提议的通过和拒绝数。
- **决定条**固定在底部：备注（拒绝时必填）、Reject、Edit then approve、Approve and run on 10。批准按钮上的数字是实际会执行的数量。

规则：审批有时限，过期的提议作废且不产生任何改动；审批绑定任务内容和目标清单，任何一项改了就要重新审批；每个决定都进审计。批准按钮只是“请求批准”，真正的批准发生在随后弹出的系统确认框里（见 4.7）。

**审批人是否必须不同于发起人是可配置的**（负责人已决定）。默认关闭，即单操作者模式，Phase 1 起就是这样（`ARCHITECTURE.md` §3.1）。稿子画的是开启的情况：发起人确认之后，请求进入另一位操作员的审批列表。关闭时是单操作者模式，本人在系统确认框里确认后任务直接运行，不产生审批请求。这个开关在 Settings 的 Safety and approvals 里，关闭它本身要过系统确认框。AI 代理的提议不受这个开关影响，始终需要人批准。

### 4.5 终端多标签

见 3.6。补充几条规则：

- 一台主机可以开多个会话，各自有独立的身份和 shell。标签上显示身份，因为同一台机器上用不同账号是常见需求。
- 关闭标签会结束会话；已结束的会话保留为只读标签，直到手动关闭，录制内容在 Task History 和审计里可查。
- 连接状态在标签下面始终可见，不用悬停。断开后自动重连，并在终端里就地显示进度。
- 高风险命令的暂扣提示画在终端组件之外，是应用自己的覆盖层（见 3.6）。终端缓冲区里的任何内容都可能来自远端，所以应用的提示、按钮和状态不写进缓冲区。
- 只读模式下终端的行为没有单独画。建议的规则是：终端仍可打开，会改变状态的命令用同一个覆盖层拦截。这一条需要和实现一起确认。
- Remote Management 页面（不出稿）是所有主机上打开的会话的汇总，用同一个终端组件。

### 4.6 只读模式与限时写模式

- 标题栏芯片是唯一的开关。点开后显示当前状态和时长选择；开启写模式要过系统确认框。
- 只读时，写操作的按钮置灰而不是隐藏，位置不变。用户知道功能在哪，也知道为什么现在不能用。
- **写模式自动限时**（负责人已决定）：默认 45 分钟，标题栏显示倒计时，到时自动回到只读。可以随时手动回到只读，立即生效。延长要过系统确认框（按钮是“Extend 30 min…”）。
- 默认时长在 Settings 里改：改短立即生效，改长要过系统确认框。
- 写模式下高风险操作仍然每次都要过系统确认框。
- 到时的时候运行中的任务怎么处理，稿子没有画。建议不中断已经开始的任务，只是不能再发起新的。
- 域级只读（`ARCHITECTURE.md` 里只读有全局和域两级）稿子没有画。建议放在域详情栏里，样式与标题栏芯片相同。

### 4.7 系统原生确认框与页面的分工

`ARCHITECTURE.md` §3.1 规定：高风险确认和审批批准不经过页面，由 Go 侧弹出系统原生确认框完成，页面脚本无法代替操作员点击。稿子据此分工：

| 在哪里 | 做什么 |
|---|---|
| 页面 | 审阅完整的目标清单和将要发送的内容；填写理由；点击带省略号的按钮发起请求。页面不收集任何确认文字，也不持有或回传确认凭证 |
| 系统原生确认框 | 最终的确认或批准。显示动作、目标数量和前几项、内容摘要的哈希前缀。默认按钮和 Esc 都是取消 |

- 页面显示的摘要必须与系统确认框里的一致，操作员靠它核对。批量确认页和审批详情页顶部的那句结论（“38 台里有 22 台会被重启”“Approve and run on 10”）就是这份摘要的页面版本。
- 会弹出系统确认框的控件有统一的画法：按钮文案以省略号结尾，旁边有“System dialog”标记或一句说明。出现的位置：写模式弹层（开启、延长）、高风险审阅框、审批决定条、终端暂扣层、LAPS 等敏感属性的 Reveal、MCP 策略条和按令牌的远程只读开关、连接表单的两个传输安全开关、Settings 的安全项。
- **安全开关不是普通设置。** 关闭“以只读启动”、延长写模式时限、关闭“审批人须不同于发起人”、跳过 TLS 校验、允许明文 LDAP 绑定、启动 MCP Server、为某个令牌开启远程只读工具，都走各自的专用方法（Guard + 系统确认框 + 审计），不经过 `SettingsService.Set`。所以它们在界面上画成“当前状态 + 带省略号的按钮”，不画成可以直接拨动的开关。收紧的方向（重新打开保护、缩短时限、关闭例外）立即生效，同样写审计。
- 系统确认框由操作系统绘制，不属于页面。稿子里给了一张示意图（4.3），文案由 Go 根据请求生成。

## 5. 设计取舍

以下是做稿子时已经定下的选择和理由。

| 取舍 | 选择 | 理由 | 代价 |
|---|---|---|---|
| 信息密度 | 13px 正文、28 到 32px 行高 | 运维场景要一屏看几十行 | 比常见的 Web 后台紧，设置里提供了宽松档 |
| 品牌色 | 只有一个蓝色 | 让状态色保持有意义 | 视觉上比较朴素 |
| AI 来源 | 单独的紫色，只用于此 | 审计和审批里必须一眼分清人和代理 | 多一个颜色要记 |
| 在线状态 | 三态，空心点表示“仅目录” | 目录存在不等于在线，是需求里明确要求区分的 | 用户需要学一次空心点的含义 |
| 终端 | 始终深色 | 命令输出的颜色约定基于深色；避免两套 ANSI 色板 | 浅色主题下有一块深色区域 |
| 只读标识 | 中性灰，不用警告色 | 只读是默认和安全的状态 | 不够醒目；靠写模式的琥珀色来形成对比 |
| 属性编辑 | 先进待提交区，再一次提交 | 多值属性和连带修改需要预览 | 改一个字段多一步 |
| 高风险确认 | 只用系统原生确认框；页面只做审阅并收集理由 | 页面脚本不能代替操作员确认；一次确认，不重复打断（写口令类属性是唯一例外，一律两级，见 4.3） | 系统确认框的样式和篇幅受操作系统限制，完整清单只能在页面里看；写口令要多点一次 |
| 风险等级 | 两级：普通写、高风险 | 与架构一致，规则少，容易记住 | 高风险内部不再区分轻重 |
| 凭据的区分方式 | 版本号和替换时间，不显示哈希或指纹 | 任何由口令推出的值都可能被离线猜解，或暴露口令复用 | 不能在界面上看出两条凭据的口令是否相同 |
| 详情呈现 | 对象用整页详情，任务和审计用右侧栏 | 对象内容多（8 个 Tab）；任务和审计需要对照列表 | 两种模式并存 |
| Tailwind 版本 | v4，CSS 优先配置 | 与 `ARCHITECTURE.md` 和 Phase 1 前端一致；token 直接写在 CSS 里 | 无 |
| 稿子的形式 | 纯 HTML + 构建好的 CSS，外壳由 JS 注入 | 双击即可打开，不需要开发服务器 | 不是 React 组件，实现时要按组件清单重写 |

## 6. 负责人的决定

以下事项在 v1 稿评审时提出，负责人已全部决定（2026-11-30）。稿子和本文已按决定修改。

| # | 事项 | 决定 | 稿子里的体现 |
|---|---|---|---|
| 1 | 界面语言 | **已决定：**简体中文和英文，默认简体中文。国际化从一开始就做，文案不写死在组件里 | Settings 的 Language 一项（简体中文 / English）。稿子本身仍是英文，没有另出中文截图 |
| 2 | 审批人是否必须不同于发起人 | **已决定：**可配置，默认关闭。单操作者模式下允许本人经系统原生确认框确认 | Settings 的“Approver must differ from requester”；高风险审阅框第 2 步注明单操作者模式下跳过；见 4.4 |
| 3 | 写模式是否带时限 | **已决定：**开启后自动限时，默认 45 分钟，到时自动回到只读 | 标题栏倒计时、写模式弹层、Settings 的“Write mode time limit”；见 4.6 |
| 4 | 高风险确认的形式与风险等级 | **已决定：**风险两级；高风险确认只用系统原生确认框，不加页面内输入确认；**凡写口令类属性一律两级原生确认**（2026-12-01，#94） | 去掉了输入“动作 + 数量”和三级风险；新增系统确认框示意图；见 4.1、4.3 |
| 5 | Users、Groups、OUs、Group Policies、Remote Management 五屏 | **已决定：**不再出稿，实现时按设计系统做 | `planned.html` 保留为内容说明；见 3.10 |
| 6 | 稿子放在哪个目录 | **已决定（默认项）：**留在顶层 `design/` | 目录不变。`ARCHITECTURE.md` 的目录结构里还没有这一项，需要另行补上 |
| 7 | 在线探测的触发方式 | **已决定（默认项）：**定时探测加手动 Probe | Computers 的 Probe 按钮与“最近探测”时间；探测范围和速率上限按架构的规定 |
| 8 | 证书指纹固定 | **已决定（默认项）：**支持按证书指纹固定域控证书。固定的是证书公钥（SPKI）的 SHA-256；校验失败不回退到跳过校验；设置和替换经系统确认框（`ARCHITECTURE.md` §6.1） | 连接诊断里的“Pin this certificate by fingerprint”保留。这里的指纹是服务器证书的公开指纹，与凭据无关 |

按决定实现时需要注意、但稿子没有画出来的地方：

- **中文界面的版面。** 稿子的列宽和按钮宽度是按英文定的。中文文案通常更短，但表头、徽标和标题栏芯片需要按两种语言各过一遍，组件不能依赖固定的文字宽度。目录里的原始数据（DN、属性名、事件日志、命令输出）不翻译。
- **单操作者模式的界面。** 审批页签在单操作者模式下只会出现 AI 代理的提议。稿子画的是开启第二人审批的项目。
- **定时探测的设置项**（间隔、演练项目里是否关闭）没有画，建议放在项目设置里。

## 7. 截图清单

每个名字对应 `design/screenshots/<名字>-dark.png` 和 `<名字>-light.png`。

| # | 名字 | 内容 |
|---|---|---|
| 1 | `01-shell-macos-readonly` | 框架，macOS，只读模式 |
| 2 | `01-shell-windows` | 框架，Windows 标题栏 |
| 3 | `01-shell-global-search` | 全局搜索 |
| 4 | `01-shell-scope-switcher` | 项目与域切换 |
| 5 | `02-overview` | Overview 仪表盘 |
| 6 | `03-domains` | 域连接列表 |
| 7 | `03-domains-connection-form` | 新建连接表单 |
| 8 | `03-domains-connection-diagnostics` | 连接测试，分阶段诊断（TLS 阶段失败） |
| 9 | `03-domains-plaintext-refused` | 连接测试：明文 LDAP 上拒绝绑定，凭据未发出 |
| 10 | `03-domains-transport-exceptions` | 域列表：传输安全例外的常驻警示 |
| 11 | `03-domains-connection-plaintext-allowed` | 连接表单：已显式允许明文绑定 |
| 12 | `04-ldap-explorer` | LDAP Explorer |
| 13 | `04-ldap-explorer-ldif-import` | LDIF 导入 |
| 14 | `05-computers` | Computers 资产台账 |
| 15 | `05-computers-grouped-selection` | 分组与多选 |
| 16 | `06-computer-overview` | 计算机详情 · Overview |
| 17 | `06-computer-properties` | 计算机详情 · Properties |
| 18 | `06-computer-terminal` | 计算机详情 · Terminal |
| 19 | `06-computer-files` | 计算机详情 · Files |
| 20 | `06-computer-processes` | 计算机详情 · Processes |
| 21 | `06-computer-services` | 计算机详情 · Services |
| 22 | `06-computer-event-logs` | 计算机详情 · Event Logs |
| 23 | `06-computer-task-history` | 计算机详情 · Task History |
| 24 | `07-tasks` | 任务队列与实时输出 |
| 25 | `07-tasks-batch-confirm` | 批量任务目标清单确认 |
| 26 | `07-tasks-high-risk-confirm` | 高风险操作审阅（系统确认框之前） |
| 27 | `07-tasks-system-confirm` | 系统原生确认框示意，macOS |
| 28 | `07-tasks-system-confirm-windows` | 系统原生确认框示意，Windows |
| 29 | `07-tasks-approvals` | 审批 |
| 30 | `08-audit-logs` | Audit Logs |
| 31 | `08-credentials` | Credentials |
| 32 | `08-mcp-server` | MCP Server |
| 33 | `08-settings` | Settings |
| 34 | `09-states` | 状态样例（整页，1440 × 1907） |
| 35 | `09-states-offline-host` | 离线主机上的终端 |
