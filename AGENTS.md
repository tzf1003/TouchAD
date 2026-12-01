# AGENTS.md：协作规范

本文面向所有在本仓库工作的人类与 AI 线程。先读 [ARCHITECTURE.md](ARCHITECTURE.md)、[ROADMAP.md](ROADMAP.md)，再读 [HANDOFF.md](HANDOFF.md) 了解在飞状态。文档与 issue 一律使用中文。

## 工作流

1. **从 issue 开始**：每个改动对应一个 issue（目标 + 验收标准）。没有 issue 先建，打上 `Phase/n`、`模块/*`、`状态/*`（以及由 Claude 执行时的 `执行/claude`）标签，并加入 GitHub Project「TouchAD」看板。范围变化时先改 issue 与 ARCHITECTURE.md §13 的需求追踪表，再改代码。
2. **分支**：AI 线程使用 `claude/<简短英文主题>`，例如 `claude/phase1-store`。以最新的 `master`（或依赖的未合并分支）为基础。
3. **草稿 PR**：开工后尽早开 **Draft PR**，描述中写 `Closes #<issue>`，说明改了什么、怎么验证（贴命令与输出摘要）、有哪些取舍。
4. **标签流转**：开始实现 → `状态/进行中`；PR 开出后 → `状态/待评审`；卡住 → `状态/阻塞`；需要负责人决定 → `状态/等用户`；合并后 → `状态/完成`。
5. **交叉评审**：PR 必须由**未参与该 PR 实现的线程**评审，作者不得评审自己的 PR。评审评论**注明被评审的 head SHA**（推送新提交后，之前的评审对新 SHA 不再有效，需要重新评审），结论按下列 4 项**逐项**写明：
   - 业务确实能跑通——有截图、E2E 或 PR 里贴的实测输出为证，不以「单测绿」代替；
   - 没有冗余或重复的实现；
   - 没有只为凑覆盖率写的机械测试（只复述实现、没有断言行为的用例）；
   - 复用了已有组件、工具与包，没有另起一套。
6. **合并条件**：评审通过、无阻塞项、**所有评审线程已解决**（含 Codex 的 P1/P2；有未解决线程就不合并）、CI 全绿，才可 **squash 合并**。作者负责盯住检查并修复失败/评审意见；是否转 Ready 与由谁合并，遵从协调者的安排。
7. **PR 要小**：一个 PR 解决一个主题（Phase 1 可拆 1–3 个 PR）；避免夹带无关重构。
8. **等待外部结果要在本回合内完成**：需要等 CI 或评审时，在本回合内用 sleep 循环轮询（如 `gh pr checks <PR> --watch`，或每隔一段时间查一次 `gh pr checks`/`gh pr view --comments`），或交给 Orca 自动化唤醒；不要结束回合后指望被唤醒。

## 提交与 PR 规范

- 提交信息简洁，用中文或英文均可，说明「为什么」。
- **不要在提交信息、PR 标题或描述里写模型名称**。
- **禁止提交密钥**：令牌、密码、私钥、真实域凭据、`.env`、导出的凭据库。测试口令只用 `deploy/samba-ad`、`deploy/windows-lab` 里公开的测试账号，且仅用于隔离实验环境；Windows ISO、虚拟机镜像、产品密钥不入库。发现已提交的密钥，立即视为泄露：轮换并从历史清除。
- 日志/错误/审计里不得出现明文凭据；新增敏感字段要加入 `internal/redact` 的规则与测试。
- **临时文件写磁盘，不写 `/tmp`**：`/tmp` 是 tmpfs，大体积临时文件（Go 构建/测试产物、构建缓存、容器日志导出、截图）会把它写满。跑 Go 命令前 `mkdir -p "$HOME/.cache/go-tmp" && export GOTMPDIR="$HOME/.cache/go-tmp"`；其余临时文件放 `$HOME/.cache/` 下，用完清理，不要提交到仓库。

## 工程约定

- **真实连接，不造假**：产品代码路径里不得返回 Mock/硬编码数据冒充真实结果。fake 只允许出现在 `_test.go`。前端在没有 Go 运行时的环境里应显示明确的错误态，而不是假数据。
- **分层**：遵守 ARCHITECTURE.md §3 的依赖规则——`ipc`/`mcpserver` 只依赖 `service`；`protocol/*` 不依赖业务、权限与存储；`mygo` 包只允许被 `cmd/touchad`、`internal/ipc`、`internal/platform` 导入，`service` 及以下通过普通 Go 接口（如 `Sink`）接收流式输出，保持可在无窗口环境下测试。
- **启动无副作用**：`mygo generate` 会运行应用到 `App.Run` 为止，因此 `App.Run` 之前只做绑定与装配；打开数据库、迁移、访问钥匙串放在 `App.WhenReady` 之后。
- **写操作与远程操作**必须经 `access.Guard` 并写审计（判定与结果两段，动作结束后调用 `Grant.Finish`），即使当前只有单操作者。
- **高风险确认不经过页面**：二次确认与审批由 Go 侧的 `access.Confirmer`（系统原生确认框）完成；不新增任何由页面申请或回传「确认凭证」的 IPC 方法。安全开关（写模式、审批人约束、跳过 TLS 校验、允许明文绑定、证书固定、启动 MCP）走各自的专用方法，不放进 `SettingsService.Set` 的键白名单（ARCHITECTURE.md §3.1）。
- **凭据只走加密通道**：明文 LDAP 上默认不发送任何凭据（`ldapx` 与 Guard 两层拒绝）；StartTLS 失败不回退；证书固定（pin）校验失败不回退到 CA 链或跳过校验（ARCHITECTURE.md §6.1）；改密码只在 LDAPS/StartTLS 上进行；不使用 NTLM 绑定 LDAP，禁止 `NTLMBindWithHash` 及任何以哈希/票据代替口令的认证（ARCHITECTURE.md §6.2）。
- **敏感属性**：LAPS、BitLocker、gMSA 等属性清单见 ARCHITECTURE.md §8.3；其值不进日志、审计与 MCP 返回，界面默认遮蔽。新增会返回目录属性的接口时必须经过这份清单。
- **前端渲染约束（安全）**：来自目标环境的任何字符串（LDAP 属性、事件日志、命令输出、主机名……）一律按纯文本渲染；禁止 `dangerouslySetInnerHTML`；不在应用窗口加载第三方/用户提供的 HTML；不放宽 `index.html` 的 CSP 与主窗口的导航允许清单，不设置 `TrustedOrigins`，不注册用于预览目标数据的自定义协议（ARCHITECTURE.md §2.2）；终端不启用剪贴板（OSC 52）与窗口内打开链接（§10）。原因：MyGo 允许应用自己的页面调用全部 Go 绑定，目标环境数据一旦成为脚本就等于控制本机服务。
- **界面规范**：视觉与交互以 `docs/design/` 为准；设计有缺口时先在对应 issue 里提出，不自行发明另一套样式。改 UI 前先读 [DESIGN.md](DESIGN.md)（代码现有的设计令牌与可复用组件清单），优先复用已有组件；确需新令牌或新组件时，在同一个 PR 里同步更新 DESIGN.md。界面文案走 `frontend/src/i18n`（简体中文与 English 两份，键集合一致），组件里不写死文案；来自目标环境的原始数据不翻译。
- **错误处理**：协议层返回带阶段与错误码的结构化错误；`ipc` 层统一编码为 `AppError`（ARCHITECTURE.md §7.2），前端只经 `toAppError` 读取；对用户展示可读诊断，原始错误经脱敏后只写本地日志。
- **测试分层**：本地只跑改动涉及的轻量测试（`go test ./internal/<改动的包>/...`、`bun run --cwd frontend test <相关文件>`），不要每次全量。CI（`.github/workflows/ci.yml`）目前**没有路径过滤，也没有 `ci:full` 之类的标签**：每次推送都会跑 `checks`、`build`（Windows/macOS）、`winhost`、`integration` 四个 job，所以草稿阶段少推送、攒成有意义的提交；合并前以 CI 在最终 head SHA 上全绿为准，再本地跑一遍 `go vet ./... && go test ./...`（见下「常用命令」）。若日后给 CI 加了路径过滤或全量标签，在这里写明：草稿 PR 只跑相关范围，转 Ready 前先加全量标签。
- **测试**：新增逻辑配单元测试（断言行为，不为凑覆盖率写机械测试）；涉及协议的改动配真实集成测试并在 PR 里贴实测输出——LDAP/目录类对 Samba AD 容器（`-tags integration`）；Windows 远程管理类对 CI `windows-latest` 本机（`-tags winhost`）；依赖域的用例对本机 Windows 域实验环境（`-tags winlab`，不进 CI，没跑就在 PR 里明说）。分工见 ARCHITECTURE.md §11.2。不能实测的部分（如 Windows/macOS 实机行为）在 PR 里明说，靠 CI 产物验证。
- **依赖**：新增第三方依赖需在 PR 里说明理由与许可证；MyGo 版本固定，升级单独 PR。
- **生成物**：`frontend/src/mygo.ts` 由 `mygo generate` 生成并提交，改动 Go 绑定后需重新生成；CI 会检查生成物是否最新。
- **不写死会随改动变化的计数**：IPC 方法数、错误码数、迁移条数、测试用例数这类总数，不写进代码断言和文档（「共 N 项」），也不在测试里断言注册表总条数；需要时由代码实时计算，或用生成的快照（如 `mygo.ts`）。多个 PR 并行时写死的计数一定互相冲突。
- **删除要彻底**：删功能、接口或错误码时，同一个 PR 里同步删调用方、测试与测试数据（含 `deploy/samba-ad` 种子）、文档（ARCHITECTURE.md §13 需求追踪表、`docs/ipc.md`、`frontend/src/i18n` 的两份文案）以及 CI 中指向它的步骤/路径；删完 `grep` 一遍旧名字确认无残留。

## 常用命令

```sh
bun install                                         # 安装前端与 MyGo CLI 依赖（在仓库根目录，Bun workspace）
go vet ./... && go test ./...                       # Go 检查与单测（含 internal/archtest 的分层与策略检查）
bun run --cwd frontend lint && bun run --cwd frontend typecheck && bun run --cwd frontend test
bun run dev                                         # 开发运行（mygo dev，热重载）
bun run generate                                    # 重新生成 frontend/src/mygo.ts
bun run build                                       # 构建应用产物（mygo build，当前平台）

# 隔离 AD 实验环境集成测试（端口与测试账号见 deploy/samba-ad/README.md）
docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
go test -tags integration ./internal/protocol/... ./internal/service/...
docker compose -f deploy/samba-ad/compose.yaml down -v
```

（以上与 `package.json`、`.github/workflows/ci.yml` 一致；脚本变更时同步更新本节。）

## 在飞状态、文档与规则沉淀

- **HANDOFF 只写在飞的工作**：长任务或线程切换前，更新 [HANDOFF.md](HANDOFF.md)：当前分支、PR、已完成/未完成、已知问题、下一步。它是快照，**PR 合并的同一刻就清理对应条目**；历史以 issue、PR 与 git 记录为准，不在 HANDOFF 里堆。
- **文档不堆积**：计划/方案类文档（`docs/spikes/` 等）完成后，要么更新成现状，要么删掉，或把结论并入 ARCHITECTURE.md；不新增与现有文档（README、ARCHITECTURE、ROADMAP、`docs/ipc.md`、`deploy/*/README.md`）重复的文档，先找现成的位置改。
- **规则沉淀**：同一类问题在评审中出现 2 次以上，评审者（或作者）就在评审评论里提议写进本文件，由后续 PR 合并进对应小节；合并时就地修订、删掉过时条目，不要只追加。
