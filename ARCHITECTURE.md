# TouchAD 架构设计

> 状态：立项版（Phase 0）。本文是后续各 Phase 实现的基线；设计变更须通过 PR 修改本文并说明理由。

TouchAD 是一个开源、现代化、面向**授权网络安全演练及企业运维**的 Active Directory 集中管理平台。它以**桌面程序**形态运行，**Agentless**：只通过标准 Windows 协议（LDAP/LDAPS/StartTLS/GC、Kerberos、WinRM/PSRP、SMB、SSH）连接域控及域内设备，遵循目标设备原有的认证与权限，**不做认证绕过，不做漏洞利用**。

## 1. 设计目标与非目标

目标：

1. 真实协议连接，不用 Mock 数据冒充真实结果（单元测试里的 fake 只在 `_test.go` 中使用）。
2. 协议层与业务层、UI 层解耦：协议层是独立接口，可被 UI、任务调度器、MCP Server 共用。
3. 所有写操作与远程执行经过「授权范围检查 → 权限检查 → 审计」统一入口。
4. 凭据加密存储，主密钥在系统钥匙串，明文不进库、不进日志。
5. 只支持 Windows 与 macOS 桌面；纯 Go、无 cgo，任何一台机器可交叉编译。

非目标：

- 不提供 Linux 桌面版、网页版（B/S）或 Docker 部署形态（Docker 仅用于隔离 AD 实验环境跑集成测试）。
- 不提供任何漏洞利用、认证绕过、横向移动、持久化类能力。
- 不在被管设备上安装 Agent。

## 2. 技术栈与选型

| 领域 | 选择 | 说明 |
|---|---|---|
| 语言 | Go 1.27.x | MyGo 要求 Go ≥ 1.27.3，`go.mod` 固定 |
| 桌面框架 | [MyGo](https://github.com/egoist/mygo)（web 前端窗口） | 纯 Go、无 cgo；系统 WebView（macOS WKWebView / Windows WebView2）；typed IPC |
| 前端 | React + TypeScript + Vite + Tailwind CSS + shadcn/ui；终端 xterm.js | 包管理用 Bun（与 MyGo 工具链一致） |
| 数据库 | SQLite（`modernc.org/sqlite`，纯 Go） | 仓储接口抽象，预留 PostgreSQL（`pgx`） |
| LDAP | `go-ldap/ldap/v3` | 含 GSSAPI 接口 |
| Kerberos | `jcmturner/gokrb5/v8`（跨平台）；Windows 域成员机可选 SSPI（`go-ldap/ldap/v3/gssapi`） | Phase 1 以 gokrb5 为主，SSPI 作为后续增强 |
| WinRM/PSRP | `masterzen/winrm`（Phase 3 评估，PSRP 若无成熟库则自研最小实现） | 见 §6.3 |
| SSH | `golang.org/x/crypto/ssh` | |
| SMB | `hirochachacha/go-smb2` | |
| MCP | 官方 `modelcontextprotocol/go-sdk`（Phase 6 复评 `mark3labs/mcp-go`） | |
| 钥匙串 | MyGo `mygo.Secrets`（macOS Keychain / Windows Credential Manager） | 经 `KeyStore` 接口隔离 |
| 打包 | `mygo build`：macOS `.app`/`.dmg`，Windows NSIS 安装包 | |
| 集成测试环境 | Docker Compose + Samba AD DC | 仅测试用，不属于应用本体 |

### 2.1 MyGo：web 前端窗口 vs 原生 `ui` 包（取舍）

MyGo 每个窗口可以显示 **web 页面**或 **原生 UI（Go 的 `ui` 包，GPU 绘制）**，同一应用可混用。

**结论：主界面使用 web 前端窗口。** 理由：

1. **终端体验**：需要多标签交互式终端，xterm.js 是成熟方案（ANSI/ 256 色/ 选择/ 搜索/ 链接/ resize），`ui` 包没有对等的终端组件。
2. **数据密集型界面**：目录树、虚拟滚动表格、属性编辑器、LDIF/PowerShell 代码编辑器（CodeMirror/Monaco）在 web 生态里有现成高质量组件；shadcn/ui 能快速得到「专业简洁、深浅色」的界面。
3. **前端工程化**：Tailwind + shadcn/ui + TypeScript 的组件与主题体系成熟，贡献者门槛低；`mygo generate` 生成的 typed 客户端让 IPC 类型安全。
4. **与 Go 解耦**：UI 只是 typed IPC 的消费者，业务全在 Go 服务；将来 MCP、CLI 复用同一批服务。

代价与风险（已评估）：

- 依赖系统 WebView：Windows 10 需要 WebView2 Runtime（Windows 11 自带）。安装包对此的处理是 Phase 1 的验证项（见 ROADMAP）。
- web 页面是「应用自己的页面」，MyGo 允许其调用全部绑定方法；因此**绝不在应用窗口里加载第三方/用户提供的 HTML**（LDAP 属性、事件日志、命令输出一律作为纯文本渲染，不用 `dangerouslySetInnerHTML`），防止被攻击域内的数据变成对本机 Go 服务的调用入口（这是本产品最重要的 XSS 约束，写入 AGENTS.md）。
- 原生 `ui` 包启动更快、内存更小；若后续出现性能瓶颈（超大目录树/日志），可对单个窗口或面板用 `ui` 包实现（MyGo 支持混用），不需要推倒重来。

> 该取舍已按任务要求写出，并会在 Phase 1 报告中标注，供负责人确认。

## 3. 总体分层

```
┌────────────────────────────────────────────────────────────────────┐
│  UI 层（frontend/）React + TS：只调用 typed IPC，不含业务逻辑       │
└──────────────▲─────────────────────────────────────▲───────────────┘
               │ MyGo typed IPC（方法/Channel/事件） │ MCP（Streamable HTTP，回环）
┌──────────────┴─────────────────────────────────────┴───────────────┐
│  接口层 internal/ipc  /  internal/mcpserver                          │
│  参数校验、DTO 转换、调用上下文（操作者身份）；不含业务规则          │
├────────────────────────────────────────────────────────────────────┤
│  应用服务层 internal/service/*（domain、directory、asset、remote、task…）│
│  业务编排；所有写操作/远程操作必经 Guard                              │
├──────────────┬──────────────────────┬──────────────────────────────┤
│ 权限层        │ 任务调度层            │ 资产层                        │
│ internal/    │ internal/task         │ internal/asset               │
│ access       │ 队列/并发/审批/超时/取消│ 台账、在线探测、授权状态      │
│ RBAC/范围/审批│                       │                              │
├──────────────┴──────────────────────┴──────────────────────────────┤
│  协议连接层 internal/protocol/*（独立接口，无业务依赖）                │
│  ldap · kerberos · winrm(psrp) · ssh · smb · netprobe(dns/tcp/tls)   │
├────────────────────────────────────────────────────────────────────┤
│  基础设施 internal/store（仓储+迁移）· internal/secret（加密/钥匙串） │
│  internal/audit · internal/redact · internal/platform                │
└────────────────────────────────────────────────────────────────────┘
```

依赖规则（用 `go vet` + 包导入检查在 CI 中保证，Phase 1 起可加 `depguard` 类检查）：

- 上层可依赖下层，**下层不得依赖上层**；`protocol/*` 不依赖 `store`、`service`、`ipc`。
- `ipc` 与 `mcpserver` 是同级的「入口适配器」，二者只依赖 `service`，**不得**直接触碰 `protocol` 或 `store`。这保证 AI（MCP）与 UI 走同一条受 Guard 保护的路径。
- 任何 `mygo.*` 依赖只允许出现在 `cmd/touchad` 与 `internal/platform`（钥匙串适配、路径），其余包保持框架无关、可在无窗口环境下 `go test`。

### 3.1 Guard：统一的授权入口

所有会改变目录、改变远程设备、或读取敏感数据的操作都经过 `access.Guard.Check(ctx, Request)`：

```
Request{ Actor, Action, ProjectID, DomainID, TargetHost?, TargetDN?, Risk, ReadOnlyOK }
  1. 只读模式？       （全局 / 域级只读 → 拒绝写类 Action）
  2. 项目范围隔离？   （域与设备必须在当前项目的授权白名单内）
  3. RBAC？           （Actor 的角色是否具备 Action）
  4. 风险与审批？     （高风险 → 需要二次确认；AI 发起的写/执行 → 只能产生「提案」，需人工审批）
  5. 审计            （无论允许/拒绝都写审计，含原因）
```

Phase 1 实现 Guard 的骨架（只读模式 + 审计 + 单操作者），完整 RBAC/范围/审批在 Phase 5 补全，但**接口从 Phase 1 起就是最终形态**，业务代码不得绕过。

## 4. 目录与包结构

```
TouchAD/
├── cmd/
│   └── touchad/                 # MyGo 应用入口：绑定服务、创建窗口
├── internal/
│   ├── app/                     # 组合根：依赖装配、生命周期
│   ├── ipc/                     # MyGo 绑定的服务（薄适配层）+ DTO
│   ├── mcpserver/               # MCP Server 适配（Phase 6）
│   ├── service/
│   │   ├── domain/              # 域连接管理（P1）
│   │   ├── directory/           # 目录管理（P2）
│   │   ├── asset/               # 资产台账（P3）
│   │   ├── remote/              # 远程设备管理（P3/P4）
│   │   └── task/                # 任务中心（P5）
│   ├── access/                  # Guard、RBAC、项目范围、审批（P1 骨架，P5 完整）
│   ├── audit/                   # 审计写入与查询、哈希链
│   ├── secret/                  # 信封加密、KeyStore 接口及实现
│   ├── redact/                  # 日志与错误脱敏
│   ├── store/                   # 仓储接口、事务、迁移器
│   │   ├── sqlite/              # SQLite 实现
│   │   ├── postgres/            # PostgreSQL 实现（预留，P5 前补）
│   │   └── migrations/          # 按方言存放的 SQL 迁移
│   ├── protocol/
│   │   ├── netprobe/            # DNS/TCP/TLS 分阶段探测
│   │   ├── ldapx/               # LDAP 连接器（对 go-ldap 的接口封装）
│   │   ├── kerb/                # Kerberos（KDC 发现、TGT/TGS、GSSAPI）
│   │   ├── winrm/  psrp/        # P3
│   │   ├── sshx/                # P3
│   │   └── smbx/                # P4
│   └── platform/                # 路径、MyGo 钥匙串适配、系统信息
├── frontend/                    # React + TS 前端工程
├── deploy/
│   └── samba-ad/                # 隔离 AD 实验环境（docker compose）
├── docs/                        # 补充文档（IPC 接口、MCP 工具、威胁模型等）
├── .github/workflows/
├── ARCHITECTURE.md  ROADMAP.md  AGENTS.md  HANDOFF.md  README.md
└── go.mod
```

## 5. 数据模型

数据库默认 SQLite（WAL，`foreign_keys=ON`），文件位于 `App.Path(PathUserData)/touchad.db`。迁移由内置迁移器按方言目录执行（`schema_migrations(version, name, checksum, applied_at)`，校验 checksum 防止已应用迁移被改动）。ID 使用 UUIDv7 文本（便于跨库迁移和排序），时间使用 UTC RFC 3339 文本（SQLite）/ `timestamptz`（PostgreSQL）。

仓储接口定义在 `internal/store`，业务只依赖接口；SQL 里避免方言特性（占位符通过 `Rebind` 适配，JSON 列在 SQLite 用 TEXT、PostgreSQL 用 JSONB）。

### 5.1 Phase 1 已创建的表

| 表 | 作用 | 关键字段 |
|---|---|---|
| `schema_migrations` | 迁移记录 | version, name, checksum, applied_at |
| `settings` | 应用设置（KV） | key, value(json), updated_at |
| `projects` | 项目/演练范围（隔离单元；P1 仅有默认项目，P5 完整启用） | id, name, description, created_at |
| `credentials` | 凭据（仅密文） | id, project_id, name, kind(`password`/`kerberos_keytab`/`ssh_key`…), username, realm, ciphertext, nonce, key_version, created_at, updated_at |
| `domains` | 域连接 | id, project_id, name, dns_name, base_dn, netbios_name, servers(json), port, transport(`ldap`/`ldaps`/`starttls`), use_gc, auth_type(`simple`/`kerberos`), credential_id, tls_ca_pem, tls_skip_verify, read_only, timeout_sec, naming_contexts(json), last_test_at, last_test_status, last_test_error, created_at, updated_at |
| `audit_logs` | 审计日志（只追加） | id, ts, actor, project_id, action, target_type, target_id, domain_id, result(`ok`/`denied`/`error`), risk, detail(json,已脱敏), prev_hash, hash |

`credentials.ciphertext` 只存信封加密后的密文；`audit_logs` 以哈希链（`hash = SHA256(prev_hash ‖ 规范化记录)`）使篡改可被发现（本机防篡改只能「可检测」，不能「不可篡改」，威胁模型见 §8）。

### 5.2 后续 Phase 将新增的表（预留设计）

| 表 | Phase | 说明 |
|---|---|---|
| `domain_scopes` / `host_scopes` | P3/P5 | 域、设备授权白名单（项目范围隔离） |
| `assets`、`asset_tags`、`asset_probes`、`asset_favorites` | P3 | 台账；区分 LDAP 计算机对象（`source=ldap`）与实测在线状态（`probes`） |
| `remote_sessions`、`command_history` | P3/P4 | 终端会话与历史 |
| `tasks`、`task_targets`、`task_runs`、`task_output_chunks`、`task_approvals` | P5 | 任务中心 |
| `users`、`roles`、`role_bindings`、`approvals` | P5 | RBAC 与审批 |
| `mcp_clients`、`mcp_tokens`、`mcp_proposals` | P6 | MCP 访问令牌、提案 |

所有表均带 `project_id`，使「项目/演练范围隔离」成为数据层约束而非 UI 约定。

## 6. 协议连接层

协议层只暴露**窄接口**，业务层与测试都针对接口编程。

### 6.1 LDAP（Phase 1 实现）

```go
package ldapx

type Transport string // "ldap" | "ldaps" | "starttls"

type Endpoint struct {
    Host      string
    Port      int            // 389/636/3268/3269
    Transport Transport
    TLS       TLSOptions     // CA PEM、SNI、是否跳过校验（高风险，写审计）
    Timeout   time.Duration
}

type Auth struct {            // 凭据明文只在内存、用完清零
    Kind     AuthKind        // Simple | Kerberos
    Username string          // DN / UPN / sAMAccountName
    Password secret.Bytes
    Realm    string          // Kerberos
    KDCs     []string
}

type Conn interface {         // 目录操作的最小接口，P2 扩展
    RootDSE(ctx) (RootDSE, error)
    Search(ctx, SearchRequest) (SearchResult, error)
    Close() error
}

type Dialer interface {
    Dial(ctx, Endpoint, Auth) (Conn, error)
}
```

- 连接器返回**分阶段错误**：`StageDNS → StageTCP → StageTLS → StageBind → StageRootDSE`，每阶段独立计时与报错（见 §6.4）。
- RootDSE 自动识别：`defaultNamingContext`（Base DN）、`rootDomainNamingContext`、`configurationNamingContext`、`schemaNamingContext`、`namingContexts`、`dnsHostName`、`ldapServiceName`、`domainFunctionality`/`forestFunctionality`/`domainControllerFunctionality`、`supportedLDAPVersion`、`supportedControl`、`supportedSASLMechanisms`、`isGlobalCatalogReady`；由 `defaultNamingContext` 推导域 DNS 名（`DC=a,DC=b` → `a.b`），NetBIOS 名通过 Configuration 分区的 `CN=Partitions` 查询（P2 起）。
- 全局编录（GC）：端口 3268（LDAP）/3269（LDAPS），`use_gc=true` 时默认端口切换。
- 连接池与回收：按（域, 服务器, 凭据）键缓存，空闲超时回收，会话超时与「只读模式」在池层生效。

### 6.2 Kerberos（Phase 1 实现 LDAP 认证所需部分）

- KDC 发现：优先用户填写的 KDC；否则 DNS SRV `_kerberos._tcp.<realm>`（`_kerberos._udp` 兜底）。
- 认证：gokrb5 取得 TGT（密码 / keytab），再经 GSSAPI（SASL `GSSAPI`）绑定 LDAP；SPN 为 `ldap/<dc-fqdn>`，因此 **Kerberos 要求用 FQDN 连接**（诊断里会明确提示用 IP 连接会失败的原因）。
- 时钟偏差、`KDC_ERR_PREAUTH_FAILED`、`KDC_ERR_S_PRINCIPAL_UNKNOWN`、`KRB_AP_ERR_SKEW` 等错误映射为可读诊断。
- 不读取、不导出系统已有的 Kerberos 票据缓存（避免触碰用户其他会话的凭据）。Windows 域成员机的 SSPI 单点登录作为 Phase 2+ 的可选增强，同样遵循「使用当前用户自己的身份」原则。

### 6.3 WinRM/PSRP、SSH、SMB（Phase 3/4）

- `remote.Session` 统一接口：`Exec`、`Shell`（交互式，对接 xterm.js）、`Upload/Download`（SMB 或 PSRP 文件通道）。
- WinRM：HTTP 5985 / HTTPS 5986；认证 Negotiate/Kerberos/Basic(仅 HTTPS) ，**使用该设备原有的认证与权限**。
- PSRP：交互式 PowerShell 与结构化对象输出（进程、服务、事件日志用 PowerShell 取回 JSON，而不是解析文本）。Phase 3 先评估开源实现的成熟度，缺口较大时自研最小 PSRP 子集。
- SSH：`x/crypto/ssh`，主机密钥采用 TOFU + 指纹固定（`known_hosts` 存数据库），变更时阻断并告警。
- SMB：`go-smb2`，用于文件浏览/传输；传输需操作员确认并审计。

### 6.4 诊断模型

```go
type StageResult struct {
    Stage   string        // dns | tcp | tls | bind | rootdse | kerberos
    OK      bool
    Elapsed time.Duration
    Detail  string        // 成功时的关键信息（解析到的 IP、TLS 版本/证书指纹、协商的 SASL 等）
    Error   *Diagnosis    // 失败时：Code、用户可读原因、建议动作；原始错误已脱敏
}
```

DNS/TCP/TLS/绑定每一阶段独立报错：前一阶段失败则后续阶段标记「跳过（依赖前序）」。常见错误给出可操作建议（例如 `LDAP Result Code 49 data 52e` → 凭据无效；`data 775` → 账户被锁定；证书未知颁发机构 → 提示导入 CA 而不是直接建议跳过校验）。

## 7. IPC 服务清单（MyGo 绑定）

前端通过 `mygo generate` 生成的 `frontend/src/mygo.ts` 调用 Go 服务；长耗时/流式场景用 `*mygo.Channel[T]`，通知用 typed 事件。所有方法的第一个参数是 `context.Context`（调用页关闭/取消时自动取消），返回 DTO（`internal/ipc` 内定义，使用 `json` 标签）。完整的逐方法文档在 Phase 1 起由 `docs/ipc.md` 维护（可由生成的 TS 客户端与 Go 注释导出，CI 校验「清单与实际绑定一致」）。

| 服务 | 阶段 | 方法（节选） | 说明 |
|---|---|---|---|
| `SystemService` | P1 | `Info()`、`Health()` | 版本、平台、数据目录、数据库驱动、钥匙串可用性 |
| `SettingsService` | P1 | `Get(key)`、`Set(key, value)`、`List()` | 主题、只读模式、会话超时等 |
| `DomainService` | P1 | `List()`、`Get(id)`、`Create(input)`、`Update(id,input)`、`Delete(id)`、`Discover(input, diag *Channel)`、`Test(id, diag *Channel)`、`TestDraft(input, diag *Channel)` | 域连接 CRUD、RootDSE 自动识别、分阶段连接测试（流式阶段结果） |
| `CredentialService` | P1 基础 / P5 完整 | `List()`、`Create(input)`、`Update(id,input)`、`Delete(id)`、`Rotate(id)` | 永不返回明文；P5 增加使用范围、过期、轮换策略 |
| `AuditService` | P1 查询 / P5 导出 | `List(filter, page)`、`Verify()`（校验哈希链）、`Export(filter)` | |
| `DirectoryService` | P2 | `Children(domainId, dn)`、`Entry(domainId, dn)`、`Search(domainId, filter, scope, attrs)`、`ModifyEntry`、`AddEntry`、`DeleteEntry`、`MoveEntry`、`ExportLDIF`、`ImportLDIF`、`Trusts`、`ACL(dn)`、`GPOs()` | 写操作必经 Guard 与审计 |
| `UserService` / `ComputerService` / `GroupService` / `OUService` | P2 | `List`、`Get`、`Create`、`Update`、`Delete`、成员/启停/重置等 | 基于 DirectoryService 的类型化视图 |
| `AssetService` | P3 | `List(filter)`、`Get`、`Import/Export`、`SetAuthorized`、`SetTags`、`Probe(ids, ch)` | 台账；区分 LDAP 计算机对象与实测在线设备 |
| `RemoteService` | P3/P4 | `Connect`、`Disconnect`、`Exec`、`OpenTerminal(sessionId, out Channel, in)`、`Processes`、`Services`、`EventLogs`、`Files.List/Read/Upload/Download`、`Network`、`Disks` | 仅授权清单内设备 |
| `TaskService` | P5 | `Propose`、`Approve`、`Reject`、`Cancel`、`List`、`Get`、`StreamOutput(taskId, ch)` | 队列、并发限制、超时、高风险二次确认；批量前展示目标清单 |
| `AccessService` | P5 | 用户、角色、项目、域/设备范围白名单 | |
| `McpService` | P6 | `Status`、`Start`、`Stop`、`Tokens`、`Tools()`、`Proposals`、`Approve/Reject` | |

事件（typed `mygo.NewEvent`）：`domain:status`（连接状态变化）、`audit:appended`、`task:updated`、`task:output`、`asset:probed`、`mcp:proposal`。

**接口约束**：IPC 方法不返回密钥/密码/令牌；输入输出 DTO 与内部实体分离；错误统一为 `AppError{Code, Message, Diagnosis?}`（经 `error` 返回，前端用 `isCallError` 识别，Code 供界面分类处理）。

## 8. 安全设计

### 8.1 威胁模型（摘要）

| 资产 | 威胁 | 缓解 |
|---|---|---|
| 域凭据 | 数据库文件被拷走 | 凭据信封加密；主密钥在系统钥匙串，不落盘 |
| 域凭据 | 日志/崩溃信息泄露 | `redact` 统一脱敏；凭据类型使用 `secret.Bytes`（`String()`/`MarshalJSON` 返回 `***`） |
| 本机 Go 服务 | 被攻击域内数据（属性、日志、命令输出）注入 JS | 前端一律纯文本渲染；不加载第三方页面；CSP 禁止内联脚本 |
| 被管目标 | AI/MCP 越权执行 | MCP 默认只读；写/执行只生成提案，须人工审批；令牌+回环绑定+Origin 校验 |
| 被管目标 | 误操作批量破坏 | 范围白名单；批量前目标清单确认；高风险二次确认；并发限制 |
| 审计 | 事后篡改 | 哈希链；`Verify()` 可检测；可选导出到外部 syslog（后续） |
| 传输 | 中间人 | 默认校验 TLS；跳过校验需显式开启并写审计；SSH 主机密钥固定 |

### 8.2 凭据加密

信封加密（Envelope encryption）：

1. 首次启动生成 32 字节主密钥 `MK`，存入 `KeyStore`（`mygo.Secrets`：macOS Keychain / Windows Credential Manager；服务名为应用 identifier，开发版自动隔离）。
2. 每条凭据：随机 12 字节 nonce，`AES-256-GCM(MK, nonce, plaintext, aad = credential_id ‖ key_version)`，密文与 nonce 入库；`aad` 绑定记录防止密文被挪用。
3. `key_version` 支持主密钥轮换（重新加密全部凭据）。
4. `KeyStore` 不可用（无钥匙串/用户拒绝）时**拒绝保存凭据**，仅允许「本次会话内存凭据」；绝不回退为明文或硬编码密钥。
5. 解密后的明文只存在于调用栈内存，使用 `secret.Bytes` 并在使用后 `Zero()`；不进日志、不进审计 detail、不通过 IPC 返回。

### 8.3 授权与审计

- RBAC：角色（`admin`/`operator`/`auditor`/`readonly`）→ 动作（`domain.read`、`directory.write`、`remote.exec`、`task.approve`…）。
- 项目/演练范围隔离：域与设备必须属于当前项目的授权白名单，否则 Guard 拒绝（无论 UI 还是 MCP）。
- 全局只读模式与每域只读：开启后所有写类 Action 在 Guard 层被拒绝，而非依赖 UI 隐藏按钮。
- 审计：每次域增删改、连接测试、目录写操作、远程执行、审批、MCP 调用均记录 `actor/action/target/result/risk/detail`；详情已脱敏；哈希链。
- 会话超时与连接回收：空闲超时后关闭连接与清零内存凭据；锁屏事件（`mygo.Power.OnLockScreen`）触发回收。
- 防未授权调用：IPC 只被应用自己的页面调用（MyGo 信任模型）；MCP 使用随机令牌、绑定 `127.0.0.1`、校验 `Origin`/`Host` 防 DNS rebinding。
- 日志：`slog` + 脱敏 Handler（字段名黑名单 + 值模式匹配，如 `password`、`secret`、`token`、`Authorization`、`ldap` 绑定密码、Kerberos 票据）。

### 8.4 AI / MCP

- 工具分级：`read`（默认开放）、`propose`（只生成提案）、`execute`（不开放；只有人工审批后由任务中心执行）。
- `propose_management_task` 不执行任何东西，只写入待审批提案；操作员在 UI 中看到目标清单与完整内容后批准。
- 每个 MCP 客户端独立令牌，可绑定到项目与只读范围，可吊销；所有调用写审计（`actor = mcp:<client>`）。

## 9. 任务调度层（Phase 5 设计要点）

- 任务 = 一个操作的描述（脚本/命令/内置动作）+ 目标集合 + 风险等级 + 超时。
- 状态机：`pending_approval → queued → running → succeeded | failed | cancelled | timed_out`。
- 调度器：全局并发上限 + 每设备串行；运行时输出写 `task_output_chunks` 并通过 Channel/事件实时推送；失败诊断分类（连接失败/认证失败/权限不足/超时/执行错误）。
- 多设备任务必须经过审批；批量前 UI 展示目标清单与内容，由操作员确认。
- 取消通过 `context` 传播到协议层；超时同理。

## 10. 前端架构

- `frontend/`：Vite + React + TypeScript + Tailwind v4 + shadcn/ui；路由使用 Hash Router（兼容自定义协议）。
- 外壳：左侧导航（Overview、Domains、LDAP Explorer、Users、Computers、Groups、Organizational Units、Group Policies、Remote Management、Tasks、Credentials、Audit Logs、MCP Server、Settings）+ 顶栏（项目/域切换、主题切换、只读模式指示）。
- 深浅色：`prefers-color-scheme` 为默认，用户可覆盖（存 `settings`，同时通过 `mygo.Theme.SetSource` 同步原生窗口外观）；配色克制，不使用渐变/霓虹。
- 数据访问：TanStack Query 封装 typed IPC；流式输出用 `Channel` 转 `AsyncIterable`；终端用 xterm.js（P3）。
- **无 Mock**：在普通浏览器里打开（没有 MyGo 运行时）时，界面显示「需要在 TouchAD 桌面程序中运行」，调用直接失败，不伪造数据。
- 渲染约束：所有来自目标环境的字符串按纯文本渲染；禁止 `dangerouslySetInnerHTML`（ESLint 规则强制）。

## 11. 测试策略

| 层级 | 做法 | 运行位置 |
|---|---|---|
| 单元测试 | 针对接口：fake `ldapx.Conn`/`KeyStore`/时钟，只出现在 `_test.go`；表驱动；覆盖加解密、迁移器、仓储、诊断阶段、脱敏、Guard | `go test ./...`（Windows/macOS/Linux CI） |
| 仓储测试 | 对真实 SQLite（`:memory:`/临时文件）跑；接口一致性测试套件，将来对 PostgreSQL 复用 | 同上 |
| 集成测试 | **真实协议**连接隔离的 Samba AD DC（`-tags integration`）：LDAP/LDAPS/StartTLS/GC、简单绑定、Kerberos、RootDSE 识别、各阶段错误（错误密码、未知主机、端口关闭、证书不受信、时钟…） | ubuntu runner + docker compose |
| 前端 | `tsc --noEmit`、ESLint、Vitest（组件与纯函数）、`vite build` | Windows/macOS CI |
| 应用构建 | `mygo build` 产出 Windows 安装包与 macOS app/dmg 作为 CI 产物 | windows-latest / macos-latest |
| 冒烟 | 启动应用（桌面 runner 上）确认窗口创建不崩溃（Phase 1 目标：构建产物验证；窗口级自动化后续评估 WebView2 的 CDP 调试端口） | CI（尽力而为） |

### 11.1 隔离 AD 实验环境（`deploy/samba-ad`）

- `docker compose up` 起一个 Samba AD DC（预置域、若干用户/计算机/组/OU、测试账号，**仅含公开的测试口令，不得复用真实口令**）。
- 暴露 389/636/3268/3269/88/53（回环端口映射），自签证书由容器生成，集成测试通过「导出 CA/跳过校验」两种方式覆盖。
- 实验环境定位：开发者与 CI 的**隔离靶场**；不连接真实企业域；文档与脚本明确标注用途，防止被误指向生产环境。
- Windows 专属协议（WinRM/PSRP）无法由 Samba 提供：Phase 3/4 采用 Windows runner 上的本机 WinRM（GitHub `windows-latest` 默认可配置 WinRM）、或自建的 Windows 测试虚拟机（需负责人提供/批准），详见 ROADMAP 的风险项。

## 12. 构建、打包与发布

- 开发：`bun run dev`（`mygo dev`，热重载前端 + 重启 Go）。
- 构建：`mygo build`（Windows：NSIS 安装包 + exe；macOS：`.app` + `.dmg`）；纯 Go 使得任意平台可交叉编译 Go 部分，但 macOS 的签名/公证与 DMG 需 macOS runner。
- CI：Windows、macOS 双平台跑 `go vet`、`go test`、前端 lint/typecheck/build、应用构建；ubuntu 跑 Samba AD 集成测试。
- 签名/公证、自动更新（MyGo 支持签名更新）放在 Phase 6 之后；Phase 1–6 的产物先作为未签名构建（CI artifact）。

## 13. 已识别的风险与待决事项

| 项 | 说明 | 处理 |
|---|---|---|
| MyGo 版本年轻（v0.x） | API 可能变动 | `go.mod` 与 `package.json` 固定版本；升级单独 PR；`mygo.Secrets` 等通过自己的接口隔离 |
| WebView2 运行时（Win10） | 缺少运行时则无法显示页面 | Phase 1 验证安装包行为；必要时引导安装 |
| Kerberos GSSAPI 的 channel binding / 签名协商 | Samba 与 AD 行为存在差异 | Phase 1 用 Samba 实测；Windows AD 实测依赖负责人提供环境 |
| PSRP 开源库成熟度 | Go 生态缺乏完整 PSRP | Phase 3 初期做评估 spike，决定接入或自研 |
| Windows 远程协议的真实测试环境 | Samba 不提供 WinRM | 见 §11.1，需要负责人决定 Windows 测试机来源 |
| 本机审计防篡改 | 本机管理员可改库 | 哈希链仅可检测；后续支持外发到集中日志 |
