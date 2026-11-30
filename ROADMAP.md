# TouchAD 路线图

任务以 GitHub Issue 管理，用 `Phase/n`、`模块/*`、`状态/*` 标签筛选。总体架构见 [ARCHITECTURE.md](ARCHITECTURE.md)。

**通用验收门槛（每个 Phase 都适用）**

- 真实协议连接；不得用 Mock 数据冒充真实结果（单测 fake 仅用于单测）。
- `go vet`、`go test`、前端 lint/typecheck/build 在 Windows 与 macOS CI 上全绿。
- 涉及协议的模块必须有对隔离 AD 实验环境（或对应协议靶机）的**真实集成测试**，并在 PR 中贴出实测命令与输出摘要。
- 所有写操作经 Guard（权限/范围检查）并写审计；凭据不明文入库、不进日志。
- 文档同步更新（README、ARCHITECTURE、IPC 接口清单）。

---

## Phase 1：项目初始化、数据库设计、基础 UI、域连接管理

**目标**：能启动一个有完整外壳的桌面应用，并真实连接一个或多个域控完成 RootDSE 识别与分阶段诊断。

范围：

- Go module、MyGo 应用骨架（Windows/macOS 起窗口）、前端工程（React + TS + Tailwind + shadcn/ui）、深浅色主题、左侧导航全量占位页。
- 数据库：SQLite schema + 迁移机制 + 仓储接口（可换 PostgreSQL）；表：设置、项目、凭据、域、审计。
- 凭据加密：信封加密，主密钥在系统钥匙串。
- 域连接管理：多域增删改；LDAP/LDAPS/StartTLS/GC；简单绑定与 Kerberos；RootDSE 自动识别 Base DN/域名/命名上下文；连接测试与分阶段错误诊断（DNS/TCP/TLS/绑定/RootDSE）；审计记录。
- CI：Windows/macOS 上 `go vet`/`go test`/前端 lint+build/应用构建；ubuntu 上 Samba AD 集成测试。
- 隔离 AD 实验环境（docker compose + Samba AD DC）。

验收标准：

1. Windows/macOS CI 构建出应用产物（安装包/app）；本机（Linux）可跑通 Go 测试、前端构建、对 Samba AD 的集成测试。
2. 新增/编辑/删除域连接，重启后数据仍在；凭据在数据库中是密文，主密钥不在数据库/磁盘文件中。
3. 对 Samba AD 的 LDAP、LDAPS、StartTLS、GC 连接测试通过；简单绑定与 Kerberos 均有真实集成测试。
4. 故意制造的失败（域名不存在、端口关闭、证书不受信、密码错误、KDC 不可达）各自在正确的阶段给出可读诊断。
5. 审计日志记录域的增删改与连接测试，哈希链校验通过。
6. UI：深浅色切换、14 个导航项均有页面、Domains 页可完成上述全部操作。

## Phase 2：LDAP Explorer、用户/计算机/组/OU

**目标**：类 Apache Directory Studio 的目录管理。

范围：目录树（懒加载、分页）、条目属性查看/编辑、LDAP Filter 查询（含保存查询）、LDIF 导入/导出、用户/计算机/组/OU 的类型化管理页（创建、改属性、启停、重置密码、成员管理、移动、删除）、信任关系视图、ACL（nTSecurityDescriptor）查看、GPO 查看（SYSVOL 元数据）、写操作权限检查 + 审计 + 只读模式。

验收标准：

1. 对 Samba AD 真实完成树浏览、搜索、条目增删改、LDIF 往返（导出再导入一致）。
2. 超过 1000 条目的容器可流畅分页浏览。
3. 只读模式下所有写操作被 Guard 拒绝并审计。
4. 写操作失败时（权限不足、约束冲突）给出 LDAP 结果码与可读解释。

## Phase 3：资产台账、连接状态、远程管理

**目标**：把域内计算机变成可管理的资产，并能连接授权设备。

范围：资产台账（主机名、FQDN、IP、域、OU、OS、版本、最近登录、在线状态、远程服务状态、标签、备注、授权管理状态）；从 LDAP 同步；区分 LDAP 计算机对象与实际在线设备（DNS + TCP + 协议探测）；搜索/筛选/分组/收藏/导入导出；WinRM/PSRP、SSH 连接；交互式终端（xterm.js，多标签、历史、实时输出）；系统信息；授权白名单（仅授权清单内设备可连）。

验收标准：

1. 台账能与 Samba AD 的计算机对象同步，并显示真实探测得到的在线/离线状态。
2. 未授权设备无法发起任何远程连接（Guard 拒绝并审计）。
3. 对至少一台真实 Windows（WinRM）和一台 SSH 主机完成交互式终端与命令执行实测；测试环境来源见下方风险。
4. 连接状态机（连接中/已连接/重连/断开/认证失败）在 UI 正确呈现。

## Phase 4：文件/进程/服务/事件日志

范围：文件浏览与授权传输（SMB/PSRP）、进程列表与终止（需确认）、服务列表与启停（需确认）、事件日志查询/过滤、网络配置、磁盘与资源。

验收标准：

1. 各视图对真实 Windows 设备返回真实数据，大数据集分页/过滤可用。
2. 文件传输需操作员确认并写审计；大文件流式、可取消。
3. 高风险动作（终止进程、停服务、删文件）二次确认。

## Phase 5：任务中心、权限、凭据、审计

范围：任务队列、并发限制、实时输出、超时、取消、失败诊断、历史、高风险二次确认；多设备任务审批与目标清单确认；RBAC；项目/演练范围隔离；域与设备授权白名单管理；凭据管理完整化（范围、过期、轮换、使用审计）；审计查询/导出；会话超时与连接回收；PostgreSQL 实现。

验收标准：

1. 多设备任务在审批前不执行；审批人看到完整目标清单与内容。
2. 取消/超时能真正终止远端执行并清理本地资源。
3. 不同角色看到/能做的事情符合 RBAC 矩阵（含自动化测试）。
4. 项目间数据隔离有测试覆盖；PostgreSQL 通过同一套仓储一致性测试。

## Phase 6：MCP Server、AI 集成、完整测试

范围：MCP Server（工具：`list_domains`、`get_domain_info`、`search_ldap`、`list_domain_users`、`list_domain_computers`、`list_domain_groups`、`get_host_info`、`check_management_status`、`list_host_services`、`list_host_processes`、`get_event_logs`、`list_tasks`、`get_task_result`、`propose_management_task`）；令牌认证与回环绑定；AI 默认只读，执行/改文件/改目录须人工审批；MCP 工具清单文档；端到端测试；安全评审；性能与稳定性；发布打包（Windows 安装包、macOS app/dmg）与文档收尾。

验收标准：

1. 使用真实 MCP 客户端完成上述全部工具的调用实测。
2. 未带令牌/来源不合法的请求被拒绝；`propose_management_task` 只产生待审批提案。
3. 全量单元 + 集成 + 前端测试在 CI 全绿；威胁模型复核完成。

---

## 风险与依赖（需要负责人关注）

| 风险 | 影响 Phase | 说明 |
|---|---|---|
| 需要 Windows 测试机/域 | 3–6 | Samba 不提供 WinRM/PSRP/事件日志；需 Windows Server/客户端测试环境（可以是 CI 的 `windows-latest` 本机 WinRM，或负责人提供的虚拟机） |
| macOS/Windows 实机验证 | 全部 | 本机开发环境是 Linux；窗口、钥匙串、安装包行为靠 CI 产物验证，需要负责人在实机上抽检 |
| 代码签名/公证证书 | 发布 | Phase 6 后评估；之前产物未签名 |
| MyGo 版本演进 | 全部 | 固定版本，升级单独评审 |
