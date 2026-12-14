# HANDOFF：在飞状态快照

> 快照时间：2026-12-07。本文只记录「此刻」的状态；合并后清理已完成项。历史以 issue、PR 与 git 记录为准。

## 当前阶段

Phase 1–3 的功能已合并到 `master`。仍开着的收尾项：Phase 1 的 #12（实机验证）；Phase 2 的 #70、#92（等负责人决定）与 #81、#82、#83。Phase 4（远程管理）进行中：#31 的 PR-1（只读，#118）与 PR-2（写操作，#125）已合并，PR-3（#129）为草稿。Phase 5（任务中心）与 Phase 6（MCP Server）尚未开始。

## 在飞分支与 PR

| 分支 | PR | 内容 | 状态 |
|---|---|---|---|
| `claude/fix-124-membership-truncation-ldif` | #127（草稿，Closes #124） | #124：成员链截断按高风险判定（P1，`searchAllWithTruncation`）；LDIF 批内改名/移动后的成员风险预览与执行一致（P2，`ldifState.origin`）；Samba 靶场用例 `TestLabLDIFRenamedMovedGroupMemberChangeMatchesExecution` | 草稿；P1 线程已回复，P2 线程（`t.Cleanup` 残留核对前置 `requireLab`）已修；新 head 待未参与实现的线程交叉评审；残留：同一份 LDIF 内较早新建的嵌套关系对预览不可见（ARCHITECTURE §3.1）；合并后删除本行 |
| `claude/p4-1-pr3-frontend` | #129（草稿，#31 PR-3） | 计算机详情新增进程与服务 Tab（前端） | 草稿，待评审 |
| `claude/weekly-doc-audit` | 本 PR（草稿，Closes #130） | 每周文档审计：删除已完成计划与过期快照，改正路径、命令与数字，合并重复内容（只改文档） | 草稿 |

## Phase 1 遗留（未完成）

1. **#12 实机验证**（issue 仍开着）。CI 只验证了构建、单测与安装包存在，下面两项要在真实 Windows/macOS 上看（Win10 缺 WebView2 已由 #71 处理：启动前检测 + 原生提示 + 退出码 3，安装包结束时引导，实机截图见 `deploy/windows-lab/README.md`，设计取舍见 ARCHITECTURE §12.4）：
   - 窗口与导航锁定（§2.2）、钥匙串读写、MyGo 桥接在生产 CSP（`connect-src 'self'`）下是否正常。
   - 安装包未签名时的系统提示（签名/公证本身在 #49）。
2. **#17 目录写操作**：风险两级、以只读启动、目录写服务（增删改/改名/移动）与编辑界面已实现。Windows 域控上的服务层用例随 #80 合并（`internal/service/directory/winlab_test.go`）；其中「非叶子」用例用 `Recursive: true` 触发树删除控件（`internal/protocol/ldapx/write.go:138`），断言的是返回的删除数（≥4）与确认次数（+1）。写入重试策略未做：写入请求发出后若连接断开，结果记为 `outcome_unknown`，由操作员重新读取核对，不自动重试。
3. **#62 界面收尾**（issue 已关闭）：token、原生外观同步、原生确认框 zh-CN/en 已实现；待负责人决定是否做设计稿 §7 的 hiddenInset 自绘标题栏（需 Windows/macOS 实机验证），原生外观与英文确认框的实机行为未验证。
4. 钥匙串不可用时只拒绝保存凭据，没有「本次会话内存凭据」；要不要做在 #41 决定（ARCHITECTURE §8.2）。

## 下一步

1. 交叉评审草稿 #129（#31 PR-3）与 #127（#124）；合并由协调者安排。#34（P4-4 网络配置、磁盘与资源）与 #35（P4-5 计算机详情整合与 Windows 靶机集成测试）待办。
2. P2 收尾（#81、#82、#83）：#81 包含 Kerberos 会话密钥清零副作用、SSPI Ed25519 单测，以及 Windows 实机验证通道绑定（#21 的通道绑定已实现但未在 Windows 域控上实测：重建环境后先跑 `TestWinlabKerberosOverTLS`（`default`/`sign`/`strict`）回填 §6.2，`LdapEnforceChannelBinding=1` 与 Server 2025 也尚未测）；#82 是 winlab 关键对象保护位只读断言与健壮性；#83 是 #18 空口令启用防护的测试与文案。

## 已决定

- Windows 测试环境：CI `windows-latest` 本机（`-tags winhost`，每个 PR）+ 本机评估版虚拟机域环境（`-tags winlab`，不进 CI）+ Samba 容器（`-tags integration`，LDAP/目录类）。见 ARCHITECTURE §11.2，落地在 #51、#23。
- PSRP：**已由负责人确认（2026-12-01，#23）**方案③——Phase 3/4 不做 PSRP，WinRS + JSON，终端走 OpenSSH；见 `docs/spikes/winrm-psrp.md`。
- 安全基线（PR #50 评审后收紧，Phase 1 已实现）：明文 LDAP 上默认不发送凭据（§6.2）；高风险确认只用 Go 侧原生确认框（§3.1）；安全开关不走 `SettingsService.Set`；审计分判定与结果两段；不支持 NTLM 绑定 LDAP；CSP 基线与导航允许清单（§2.2）。敏感属性清单（§8.3）、MCP 工具分级（§8.4）、终端转义序列限制（§10）在各自的 Phase 落地。
- 负责人对设计取舍的决定（2026-11-30，正文在 ARCHITECTURE §3.1、§6.1、§6.4、§10，清单在 ROADMAP 末尾）：界面简体中文 + English，默认中文；写模式限时（默认 45 分钟）；风险只分两级，高风险只用原生确认框；审批人是否须不同于发起人可配置，默认关闭；在线探测 = 定时 + 手动；支持按 SPKI SHA-256 固定域控证书（#60）；许可证 Apache-2.0。

## 需要负责人决定（详见 ARCHITECTURE §14、ROADMAP 末尾）

- 是否需要本地多操作者与双人审批——Phase 5 开始前（#39）。
- PostgreSQL 是否实际实现——Phase 5（#43）。
- 代码签名/公证证书——Phase 6（#49）。
- 实机抽检：请在 Windows 与 macOS 上各装一次 CI 产物，覆盖上面 #12 的两项。
- 状态/等用户：#32（P4-2 文件浏览与授权传输）、#33（P4-3 事件日志查询）、#70（敏感值复制）、#92（启动期失败的原生提示）。

## 已知问题与环境备注

- CI（`.github/workflows/ci.yml`）：pull_request 与 master/main 的 push 都跑 4 个 job（`checks`、`build`、`winhost`、`integration`），没有路径过滤，只改文档的 PR 也会全量跑；各 job 的内容以 ci.yml 为准。
- `master` 分支未开启保护；合并纪律靠 AGENTS.md 的流程约束。
- 开发机是 Linux：可以跑 Go 测试、前端检查、Samba 集成测试并交叉构建，但不能运行窗口；窗口、钥匙串、安装包行为只能靠 CI 产物与负责人实机抽检。
- 迁移 0002（`domains.tls_pins`，#60）**不支持回滚**：`internal/store/sqlite/migrate.go` 没有降级逻辑；升级后数据库登记了版本 2，旧版程序启动时会以「数据库含有本程序未知的迁移版本」拒绝启动（`internal/store/sqlite/migrate.go:95`）。要退回旧版只能还原升级前的数据库备份（升级前先复制数据目录）；`ALTER TABLE domains ADD COLUMN tls_pins TEXT NOT NULL DEFAULT '[]'` 对已有行是安全的，没有数据改写。
- 本机 Samba 靶场的 compose 项目名固定为 `touchad-samba-ad`：多个工作树/线程共用同一套容器，别人 `down -v` 或重建后端口会短暂失联（集成测试大面积 0.00s 失败即此症状），重新 `up -d --build --wait` 即可。
- Phase 2 靶场种子（#22）只在 dc-strict 首次启动时执行；旧卷需要 `down -v` 重建才有 `OU=P2Lab`。`seed-phase2.sh` 可对运行中的 dc-strict 重跑（幂等）。种子里的 GPO 链接不放在 `OU=Corp`（`TestLabGPOsMatchSambaTool` 会改它），禁用用户不要超过 100 个（`TestLabObjectsListAndDetail` 的上限）。
- 范围检索续取（`ldapx.ReadEntry` 的 `member;range=N-*`）在 Samba 上不会被触发（Samba 不分段），目前只有 `internal/protocol/ldapx/rangeread_test.go` 与 `internal/service/directory/ldif_range_test.go` 的 fake 覆盖（后者经导出路径）；真实 Windows DC 上的覆盖没有 issue 跟踪（#82 只覆盖保护位断言，不含续取）。
- 推迟项（原属 #22，#22 已关闭）：`directory.write_constraint`/`write_schema`/`write_entry_exists` 的 Samba 实测（测试中目前只有 `internal/service/directory/ldif_concurrency_test.go` 引用这些码）；MCP 来源的整条剔除路径（MCP Server 在 Phase 6）。
