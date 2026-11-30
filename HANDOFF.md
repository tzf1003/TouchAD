# HANDOFF：在飞状态快照

> 快照时间：2026-11-30。本文只记录「此刻」的状态；合并后清理已完成项。历史以 issue、PR 与 git 记录为准。

## 当前阶段

Phase 1 的 #53 已合并，其余三个草稿 PR 叠在一起等待合并（见下表）。立项文档（PR #50）已合并到 `master`。

## 在飞分支与 PR

| 分支 | PR | 内容 | base |
|---|---|---|---|
| `claude/phase1-data` | #54（Closes #4 #5 #6） | SQLite/迁移/仓储、凭据加密、审计/脱敏/Guard | `master`（#53 已合并） |
| `claude/phase1-protocols` | #56（Closes #7 #8 #11） | netprobe/LDAP/Kerberos、Samba AD 靶场、CI 集成测试 job | `claude/phase1-data` |
| `claude/phase1-ui` | #57（Closes #9 #10 #13） | 域/访问/凭据/审计/设置服务与 IPC、四个页面、docs/ipc.md | `claude/phase1-protocols` |

合并顺序：#54 → #56 → #57（#53 已合并）；每合并一个，把下一个的 base 改到 `master` 并 rebase。

## 未完成 / 下一步

1. 对四个 PR 做交叉评审（评审须注明被评审的 head SHA）；合并后清理本表。
2. 设计系统（#14）落地后，把 `frontend/src/styles/theme.css` 的 token 替换为设计系统的 token（主题 token 集中在这一处）。
3. 许可证：`LICENSE`（Apache-2.0）已随 #53 合并。
4. Windows/macOS 实机行为（窗口、钥匙串、WebView2 桥接所需 CSP `connect-src`、Win10 WebView2 运行时）未在本机验证，靠 CI 产物与负责人实机抽检。
5. #51（本机 Windows 域实验环境）与 #23（WinRM/PSRP spike）可提前启动；Kerberos 在 Windows 域控上的通道绑定行为靠 #21/#51 验证。
6. 偏差与新增决定见 ARCHITECTURE §13.5。

## 已决定

- Windows 测试环境（2026-11-30）：CI `windows-latest` 本机 + 本机评估版虚拟机（Windows Server Core 域控 + 1 台成员机）结合，Samba 容器继续用于 LDAP/目录类测试。见 ARCHITECTURE §11.2，落地在 #51、#23。
- 交叉评审后的安全收紧（2026-11-30，PR #50 评审）：明文 LDAP 上默认不发送任何凭据，「允许明文绑定」是按域的高风险开关（§6.2）；高风险确认与审批用 Go 侧原生确认框，不经页面（§3.1）；安全开关不走 `SettingsService.Set`；审计分判定与结果两段；敏感属性清单（§8.3）；MCP 工具分 `read`/`probe`/`remote-read`/`propose` 四级（§8.4）；不支持 NTLM 绑定 LDAP、禁止 `NTLMBindWithHash`；CSP 基线与导航允许清单（§2.2）；终端转义序列限制（§10）。这些已同步到相关 issue（Phase 1 的 #2–#4、#6–#12 有改动）。

- 负责人对设计取舍的决定（2026-11-30）：界面简体中文 + 英文、默认中文；审批人是否须不同于发起人可配置，单人模式允许本人经原生确认框确认；写模式开启后自动限时（默认 45 分钟）回只读；高风险确认分两级、只用原生确认框；Users/Groups/OU/GPO/Remote Management 五屏不再出稿、实现时按设计系统做；在线探测 = 定时 + 手动；支持按证书指纹固定域控证书（后续 Phase）。

## 需要负责人决定（详见 ARCHITECTURE §14、ROADMAP 末尾）

- PSRP 是否必须完整实现——#23 spike 之后。
- 是否需要本地多操作者与双人审批——Phase 5 开始前。
- PostgreSQL 是否实际实现——Phase 5。
- 代码签名/公证证书——Phase 6。

## 已知问题与环境备注

- CI 在 #53 起生效：ubuntu 一致性检查、windows/macos 构建与测试；Samba 集成测试 job 在 #56 起生效。
- `master` 分支未开启保护；合并纪律靠 AGENTS.md 的流程约束。
- 开发机是 Linux：窗口、钥匙串、安装包行为只能靠 CI 产物与负责人实机抽检验证。
