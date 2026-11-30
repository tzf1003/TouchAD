# HANDOFF：在飞状态快照

> 快照时间：2026-11-30。本文只记录「此刻」的状态；合并后清理已完成项。历史以 issue、PR 与 git 记录为准。

## 当前阶段

Phase 0（立项）。仓库只有文档，尚无代码。

## 在飞分支与 PR

| 分支 | PR / Issue | 内容 | 状态 |
|---|---|---|---|
| `claude/bootstrap-docs` | PR #50（`Closes #1`） | ARCHITECTURE / ROADMAP / AGENTS / README / HANDOFF 定稿 | 草稿 PR；首轮评审意见已处理，待复审 |
| `claude/ui-design-v1` | PR #52（`Closes #14`） | 设计系统与设计说明（`docs/design/`）、可交互静态稿（`design/mockups/`）、截图（`design/screenshots/`） | 草稿 PR；首轮评审意见与负责人对 8 项设计取舍的决定已落实（`docs/design/UI-DESIGN.md` 第 6 节），等待对新 head 重新评审 |

## 已完成

- 标签体系：`状态/*`、`执行/claude`、`Phase/1`–`Phase/6`、`模块/*`。
- Issue：立项 #1；Phase 1 #2–#13；UI 设计 #14；Phase 2 #15–#22；Phase 3 #23–#30、#51；Phase 4 #31–#35；Phase 5 #36–#43；Phase 6 #44–#49。清单与分组见 ROADMAP.md。
- GitHub Project「TouchAD」：<https://github.com/users/tzf1003/projects/3>（看板按状态分列，另有 `Phase` 字段；全部 issue 已加入）。目前为私有可见性，是否公开由负责人决定。
- 技术验证（未入库，结论已写入 ARCHITECTURE §2.2、§6.2）：
  - MyGo v0.10.0 下 `cmd/touchad` + `frontend/` 工作区布局可用；`mygo generate` 写出 `frontend/src/mygo.ts`；Linux 上可交叉构建 Windows exe 与 macOS app。
  - go-ldap 没有 SASL 安全层；gokrb5 路径不带 channel binding（Windows SSPI 路径带，但仅限当前登录用户）→ Phase 1 的 Kerberos 限定在 LDAPS/StartTLS，明文 LDAP 上默认不发送任何凭据。

## 未完成 / 下一步

1. PR #50 复审并合并（由协调者安排；评审须注明被评审的 head SHA）。
2. 合并后启动 Phase 1，建议按 ROADMAP 的 A → B → C 三个 PR 分组推进；第一个是 #2 + #3 + #12。
3. #51（本机 Windows 域实验环境）与 #23（WinRM/PSRP spike + CI Windows 本机靶机）可在 Phase 2 期间提前启动。

## 已决定

- Windows 测试环境（2026-11-30）：CI `windows-latest` 本机 + 本机评估版虚拟机（Windows Server Core 域控 + 1 台成员机）结合，Samba 容器继续用于 LDAP/目录类测试。见 ARCHITECTURE §11.2，落地在 #51、#23。
- 交叉评审后的安全收紧（2026-11-30，PR #50 评审）：明文 LDAP 上默认不发送任何凭据，「允许明文绑定」是按域的高风险开关（§6.2）；高风险确认与审批用 Go 侧原生确认框，不经页面（§3.1）；安全开关不走 `SettingsService.Set`；审计分判定与结果两段；敏感属性清单（§8.3）；MCP 工具分 `read`/`probe`/`remote-read`/`propose` 四级（§8.4）；不支持 NTLM 绑定 LDAP、禁止 `NTLMBindWithHash`；CSP 基线与导航允许清单（§2.2）；终端转义序列限制（§10）。这些已同步到相关 issue（Phase 1 的 #2–#4、#6–#12 有改动）。

## 需要负责人决定（详见 ARCHITECTURE §14、ROADMAP 末尾）

- 开源许可证（建议 Apache-2.0）——Phase 1 首个代码 PR 合并前。
- PSRP 是否必须完整实现——#23 spike 之后。
- 是否需要本地多操作者与双人审批——Phase 5 开始前。
- PostgreSQL 是否实际实现——Phase 5。
- 代码签名/公证证书——Phase 6。

## 已知问题与环境备注

- 仓库尚无 CI（#12 落地前 PR 没有自动检查）；立项 PR 只含文档。
- `master` 分支未开启保护；合并纪律靠 AGENTS.md 的流程约束。
- AGENTS.md「常用命令」在 Phase 1 骨架合并前不可用。
- 开发机是 Linux：窗口、钥匙串、安装包行为只能靠 CI 产物与负责人实机抽检验证。
