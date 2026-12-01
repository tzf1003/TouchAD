# P3-4 设备授权清单与范围检查：实施计划（#26）

> 状态：**计划，尚未实现**。§8 的取舍点需要负责人确认后再开工（§10 的 PR-0 不依赖取舍，可先做）。
> 本文件是计划类文档：#26 合并后把结论并入 ARCHITECTURE.md（§3.1、§5.2、§7.1、§8.3、§13），然后删除本文件（AGENTS.md「文档不堆积」）。

## 0. 结论速览

- **谁来拦**：`access.Guard`。远程类 Action（会向目标设备发包的动作）在 Guard 第 2 步做范围检查，不在清单内一律拒绝并审计；UI 的禁用态只是提示，直接调 IPC 也过不去。
- **清单是什么**：`host_scopes`（按资产 / OU 子树 / 主机名模式 / IP·CIDR，允许或排除）加 `domain_scopes`（域级闸门）。判定规则：**域闸门未开 → 拒绝；命中任一排除 → 拒绝；命中任一允许 → 授权；否则拒绝**。
- **`assets.authorization` 列**：改为「生效授权状态」的物化结果，只由范围重算写入；同步、普通编辑、导入都不再写它（顺带根治 #91 N1）。Guard 判定时**实时重算**，不信物化列，所以物化列漏更新只会造成显示滞后，不会放行。
- **IP/CIDR**：两段判定——清单阶段比对台账 IP；拨号前用**实际拨号 IP** 再判一次并钉住该地址拨号，DNS 变了就按新地址重新判定。
- **放宽与收紧不对称**：授权（放宽）= `asset.authorize`，受只读约束 + 两级原生确认；撤销（收紧）= `asset.deauthorize`，只读模式下也能做、不弹确认、照常审计。
- **撤销即断开**：范围重算给出「由授权变未授权」的资产集合，提交后通知远程会话管理按资产回收会话；另有建连后复核与清扫两道兜底。
- **拆 3 个 PR**：PR-0（#91 遗留 N1–N3）→ PR-A（迁移、判定、Guard、服务、IPC、测试）→ PR-B（界面）。

## 1. 现状与约束（已核对代码，基于 master `bd70d17`）

| 事实 | 位置 | 对本计划的含义 |
| --- | --- | --- |
| `assets.authorization` 已存在，`CHECK IN ('unauthorized','authorized')`，默认 `unauthorized` | `internal/store/migrations/sqlite/0004_assets.sql` | 不改列定义（SQLite 改 CHECK 要重建表）；只改写入方 |
| `AssetRepo.Update` 覆盖整行；同步把资产读进内存后整行写回 | `internal/store/asset.go`、`internal/service/asset/sync.go`（`doSync`/`upsert`） | #91 N1：会把撤销的授权写回，必须先修 |
| 孤儿资产认领时核对域 SID 并把授权重置为未授权 | `sync.go`（认领分支） | 授权不随域重建继承——范围表要沿用同一语义 |
| Guard 步骤：只读 → `Policy.Allow` → 明文 → 高风险确认（`Reconfirm` 非空则两级）→ 确认后复判只读 → 审计 | `internal/access/guard.go` `check()` | 范围检查插在只读之后、`Policy` 之前（ARCHITECTURE §3.1 第 2 步） |
| `Policy.Allow(req, spec) (bool, string)` 没有 ctx、不能返回错误，拒绝码固定 `access.policy` | `guard.go` | 范围检查不塞进 `Policy`，单独一步、单独错误码 |
| `ActionSpec{Write, Target, ExemptGlobalReadOnly, MinRisk, AuditAllowed}`；资产写入三个动作豁免全局只读 | `internal/access/actions.go` | 新增 `Remote` 标记与两个授权动作；授权动作**不**豁免只读 |
| 原生确认框列出动作、发起者、风险项（逐条不截断）、目标数量与前 5 项、摘要前 12 位 | `internal/platform/confirm.go` | 批量授权直接复用；完整设备清单放在页面里的预览 |
| 预览→提交用 `ExpectDigest` 核对「提交的就是预览过的那份」 | `internal/service/asset/csv.go` | 批量授权的预览/提交沿用同一做法 |
| `session.Manager[C]` 有 `RecycleWhere(match, reason)` | `internal/session/session.go` | 撤销后关闭会话直接用它 |
| `netprobe.Target.Addr`、`winrm.Target.Addr` 非空时跳过 DNS 直连 | `internal/protocol/netprobe`、`internal/protocol/winrm/target.go` | 「解析一次、判定、钉住拨号」不需要改协议层 |
| SQLite 已开 `foreign_keys(1)`、`_txlock=immediate`，有 `Store.InTx` | `internal/store/sqlite/sqlite.go` | 可以用外键级联；重算放在一个事务里 |
| 前端还没有资产台账页（`Computers.tsx` 目前是目录对象页，`AssetService` 只有生成的绑定） | `frontend/src/pages` | 台账页入口属于 #30；#26 的界面范围见 §5 |
| #25/#27/#28 尚无已推送的分支 | `git ls-remote` | 给它们的接口由本计划提出；谁先合并以谁的命名为准，另一方适配 |

来自 #26 评论的硬约束：`SetAuthorized` 是独立高风险动作，受只读约束并走两级原生确认，不得复用 `asset.write` 的只读豁免；资产改挂新域时授权与范围作废；#91 N1 必须在 #26 之前或之内修掉。

## 2. 数据模型与语义

### 2.1 迁移（`0005_scopes.sql`；编号被并行 PR 占用则顺延）

```sql
-- 域级闸门：有行 = 该域的设备允许进入本项目的远程管理范围
CREATE TABLE domain_scopes (
    project_id  TEXT NOT NULL REFERENCES projects(id),
    domain_id   TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    note        TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,           -- Actor，如 local:operator
    created_at  TEXT NOT NULL,
    PRIMARY KEY (project_id, domain_id)
);

CREATE TABLE host_scopes (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES projects(id),
    kind        TEXT NOT NULL CHECK (kind IN ('asset', 'ou', 'hostname', 'cidr')),
    effect      TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    domain_id   TEXT REFERENCES domains(id) ON DELETE CASCADE,   -- ou 必填；hostname/cidr 可空（空 = 项目内所有设备）
    asset_id    TEXT REFERENCES assets(id) ON DELETE CASCADE,    -- 仅 kind='asset'
    pattern     TEXT NOT NULL DEFAULT '',                        -- ou：规范化 DN；hostname：小写通配；cidr：规范化前缀
    note        TEXT NOT NULL DEFAULT '',                        -- 授权依据/说明，纯文本
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    CHECK ((kind = 'asset') = (asset_id IS NOT NULL)),
    CHECK ((kind = 'asset') = (pattern = '')),
    CHECK (kind <> 'ou' OR domain_id IS NOT NULL)
);
CREATE UNIQUE INDEX host_scopes_asset ON host_scopes(project_id, asset_id) WHERE kind = 'asset';
CREATE UNIQUE INDEX host_scopes_rule  ON host_scopes(project_id, kind, effect, IFNULL(domain_id, ''), pattern) WHERE kind <> 'asset';
CREATE INDEX host_scopes_project ON host_scopes(project_id);
CREATE INDEX assets_ip ON assets(project_id, ip) WHERE ip <> '';
```

- 规则**不可编辑**：改 = 删 + 建。这样每次变更要么纯收紧、要么纯放宽，审计与确认都简单。
- 每台资产最多一条 `kind='asset'` 行（要么显式允许，要么显式排除）。
- 域删除时 `domain_scopes` 与绑定该域的规则靠外键级联消失；`kind='asset'` 行的处理见 §7.2。

### 2.2 判定规则

输入是资产的「事实」`{id, source, domain_id, dir_state, dn, hostname, fqdn, ip}` 加项目的规则集，纯函数、无 IO：

```
0. 资产不存在，或 dir_state = 'deleted'                      → 未授权
1. 目录设备（source = 'ldap'）：domain_id 为空（孤儿），
   或 domain_scopes 里没有该域                               → 未授权（原因：域不在范围内）
2. 命中任一 effect = 'deny' 的规则                           → 未授权（记下规则）
3. 命中任一 effect = 'allow' 的规则                          → 已授权（记下规则，供界面显示 "by rule …"）
4. 其余                                                      → 未授权（默认拒绝）
```

「按资产授权」与「按范围授权」是同一张表里的不同 `kind`，关系就是上面第 2、3 步：**排除优先，其次命中任一允许即授权**。手工设备没有域，不过第 1 步，只看规则。

### 2.3 各类规则怎么匹配

| kind | 匹配 | 规范化与校验 |
| --- | --- | --- |
| `asset` | `asset_id` 相等 | —— |
| `ou` | 规则的 `domain_id` 与资产相同，且资产 DN 位于规则 DN 的子树内（按 RDN 逐段比较，不做字符串后缀匹配） | 用现有 DN 解析规范化后存；属性名与值大小写不敏感；必须落在该域的 `naming_contexts` 内；允许任意容器 DN（含 `CN=Computers`、域根） |
| `hostname` | 规则 `domain_id` 为空或与资产相同；模式**不含 `.`** 时比对短主机名，**含 `.`** 时比对 FQDN | 只支持 `*`、`?`，不支持正则；ASCII 小写折叠，去尾部 `.`；`*` 与 `?` **不跨 `.`**（`*.corp.example` 匹配 `ws01.corp.example`，不匹配 `a.b.corp.example`）；拒绝没有字面字符的模式（`*`、`*.*`、`??`） |
| `cidr` | 规则 `domain_id` 为空或与资产相同；资产 IP 落在前缀内；**资产没有 IP 时不匹配** | `netip.ParsePrefix(...).Masked()` 规范化；单个 IP 存成 `/32` 或 `/128`；IPv4 映射的 IPv6 先还原；拒绝带 zone 的地址与 `/0` |

### 2.4 `assets.authorization` 是物化的生效状态

- 值仍是 `unauthorized` / `authorized`，含义改为「按 §2.2 用台账里记录的事实算出来的结果」。列表筛选、分组、台账页的 Authorisation 列继续直接读它。
- **只有一个写入方**：`asset` 服务的范围重算（`recomputeScope`）。它在一个事务里读规则与资产、写回有变化的行，并返回 `{Granted, Revoked []资产 ID}`。
- 触发重算的地方：规则/域闸门增删、`SetAuthorized`、同步一轮结束、资产新建/编辑/删除/导入、域删除。
- **Guard 不读这一列**，每次检查用同一个判定函数实时算（一行资产 + 项目规则，本地 SQLite 读取，量级很小；先不加缓存——缓存失效出错就是放行错误）。测试里断言「物化列与实时判定一致」。

### 2.5 IP/CIDR 基于什么、DNS 变了怎么办

LDAP 同步拿不到 IP（`syncAttrs` 里只有 `dNSHostName`），所以台账里的 `assets.ip` 只有手工录入、CSV 导入，以及以后 #25 探测解析后写回这三个来源。计划采用两段判定：

1. **清单判定**（决定显示状态、能否开始连接）：CIDR 规则与台账 IP 比对。没有 IP 的资产不会被 CIDR 规则命中——允许规则不生效、排除规则也暂时判不出来，留给第 2 段。
2. **拨号判定**（强制）：连接器解析出地址后、发出第一个包之前，用**实际要拨的 IP 代替台账 IP 把 §2.2 重算一遍，结果仍须是已授权**。通过后把该 IP 填进 `Target.Addr` 直连，不再二次解析（避免「判定用 A、拨号用 B」）。多条 A/AAAA 记录时逐个判定，只拨通过的；一个都不过就拒绝。

由此得到的行为：

- 靠 OU/主机名/按资产授权的设备，DNS 指到被排除的网段时在拨号前被拒。
- 只靠 CIDR 允许的设备，DNS 指到范围外的地址时在拨号前被拒，即使台账 IP 还在范围内。
- 已建立的会话绑定在已核对过的 IP 上，不受之后的 DNS 变化影响；每次新建连接都重新解析、重新判定。
- 解析结果与台账 IP 不同**不会**自动改台账、也不会自动改授权状态；是否写回由 #25 决定，写回后照常触发重算。
- **已知限制**：目录设备在 #25 落地前多数没有 IP，对它们「只用 CIDR 允许」不会生效，界面给出原因「没有已知 IP，CIDR 规则无法判定」。目录设备用 OU/主机名规则授权；CIDR 在 P3 主要用于手工设备和排除网段。是否允许对未授权设备做「仅 DNS 解析」来补 IP，见 §8 T3。

## 3. Guard 集成

### 3.1 动作注册表（`internal/access/actions.go`）

```go
type ActionSpec struct {
    // …现有字段
    Remote bool // 远程类动作：会向目标设备发包。Guard 要求目标是台账资产且在授权清单内
}

ActAssetAuthorize   = "asset.authorize"   // {Write: true, MinRisk: RiskHigh, AuditAllowed: true}                      不豁免只读
ActAssetDeauthorize = "asset.deauthorize" // {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true}
```

- `asset.probe`（#25）、`remote.*`（#27/#28/#29）由各自的 PR 注册并置 `Remote: true`；#26 不替它们注册。
- 新增一条注册表约定测试：名字以 `remote.` 开头或等于 `asset.probe` 的动作必须 `Remote == true`（遍历 `DefaultActions()`，不断言条数）。

### 3.2 检查点（`guard.go` `check()`，只读判定之后、`Policy.Allow` 之前）

```
if spec.Remote {
    req.TargetType 必须是 "asset" 且 req.TargetID 非空，否则拒绝        // 远程动作只能指向台账资产，不接受随手输入的主机名/IP
    读取资产事实与项目规则 → 判定（§2.2）
    未授权 / 读取出错 → DeniedError{Code: "access.out_of_scope"} + 审计    // 出错一律按未授权处理
    已授权 → 把命中的规则写进审计判定的 detail（scope_rule），并用资产的主机名填 TargetHost
}
```

- 新错误码 `access.out_of_scope`，与 `access.read_only`、`access.policy` 区分开，对应 UI-DESIGN「Not allowed」里的第二种原因（对象在项目范围之外）。
- 与 Actor 无关：`local:*`、`mcp:*`、`system` 走同一段代码。

### 3.3 给 #25 / #27 / #28 / #29 的窄接口

执行路径只有一个入口——`Guard.Check`，这样拒绝与放行都有审计，直接调 IPC 也绕不过。消费方在自己的包里声明下面的接口，`*access.Guard` 满足它；单测用 `accesstest` 里的真实 Guard 加内存库，不需要另写 fake 策略。

```go
// 在 service/remote（#27/#28/#29）与 service/asset 的探测（#25）里声明
type RemoteGate interface {
    // 远程动作的总入口。req = {Action: <Remote 动作>, TargetType: "asset", TargetID: <资产 ID>, …}
    // 不在清单内：返回 *access.DeniedError{Code: "access.out_of_scope"}，已写审计。
    Check(ctx context.Context, req access.Request) (*access.Grant, error)

    // 解析出地址后、拨号前调用（§2.5 第 2 段）。通过后只能拨这个 IP。
    // 不通过：返回 access.out_of_scope，并在同一条审计请求下补记拒绝原因。
    AuthorizeDial(ctx context.Context, gr *access.Grant, ip netip.Addr) error

    // 不写审计的复核：建连成功后、会话清扫时用（类比现有的 StillWritable）。
    StillInScope(ctx context.Context, projectID, assetID string) error

    // 不写审计的批量划分：探测调度、批量操作条「将跳过 N 台不在范围内的设备」用。
    PartitionInScope(ctx context.Context, projectID string, assetIDs []string) (in, out []string, err error)
}
```

约定：

- **默认拒绝**：#26 合并前，#27/#28 用的「默认拒绝」桩保持不变；#26 合并时由真实实现替换并删除桩。如果它们已合并的桩是 `Authorized(ctx, projectID, assetID) (bool, error)` 这类形状，用 `StillInScope` 实现它即可——但它只能用于复核，**执行前必须走 `Check`**，桩接口不得成为第二个不写审计的入口。
- 每台设备一次 `Check`：批量远程动作逐台判定、逐台审计。定时探测的放行记录量由 #25 用 `AuditAllowed: false` 控制（拒绝仍然必记）；调度器先用 `PartitionInScope` 筛掉未授权设备，不要让定时任务每轮对未授权设备刷一遍拒绝审计。
- 会话复用不免检：`session.Manager.Get` 命中已有会话时，本次 `Exec`/`Shell` 仍先过 `Check`。

### 3.4 撤销后关闭已建立的会话

```go
// internal/service/asset
type ScopeRevocation struct {
    ProjectID string
    AssetIDs  []string
    Reason    string // 中文诊断，如「设备授权已撤销，已断开远程会话」
}
func (s *Service) OnScopeRevoked(fn func(ScopeRevocation) (closed int))
```

1. **主动回收**：任何让资产「由授权变未授权」的变更（§2.4 列出的全部触发点）在事务提交后调用已注册的回调。`service/remote` 的回调对自己的 `session.Manager` 调 `RecycleWhere(键属于这些资产, reason)`，终端与在跑的命令随连接关闭而结束，`remote:status` 事件带上原因。组合根里的接线照 `a.Domain.OnChange(a.Directory.Forget)` 的写法：`a.Assets.OnScopeRevoked(a.Remote.RevokeAssets)`。回调返回关闭的会话数，写进这次撤销的审计结果。
2. **建连后复核**：拨号与握手成功后、把会话交给调用方之前再调一次 `StillInScope`，不通过就关掉——堵住「判定通过 → 撤销并回收 → 连接才建好」的窗口。
3. **清扫兜底**：远程会话的空闲清扫（#27 已有）顺手对存活会话调 `StillInScope`。

在飞的操作会被打断（验收要求「已建立的会话被关闭」），这与写模式到期「不打断已放行的动作」不同；被打断的动作在 `Grant.Finish` 里记失败与原因。

#27 若晚于 #26 合并，由 #27 的 PR 完成第 1 步的接线与第 2、3 步；#26 自己用真实的 `session.Manager[假连接]`（`_test.go` 内）验证回调与回收。

## 4. 授权、撤销与确认

### 4.1 操作与动作的对应

| 操作 | 效果 | 动作 | 只读模式 | 确认 |
| --- | --- | --- | --- | --- |
| `SetAuthorized(ids, true)`、新增允许规则、删除排除规则、打开域闸门 | 放宽 | `asset.authorize` | 拒绝 | 两级原生确认 |
| `SetAuthorized(ids, false)`、新增排除规则、删除允许规则、关闭域闸门 | 收紧 | `asset.deauthorize` | 允许 | 不弹框（页面内普通确认即可），审计 |
| 手工设备新建/编辑、CSV 导入，**且会使设备由未授权变为已授权** | 放宽 | 该次写入改按 `asset.authorize` 过 Guard | 拒绝 | 两级原生确认 |
| 同步导致设备落入/移出范围 | 目录事实变化 | 仍是 `asset.sync`（`system`/操作者） | 不受限 | 无；结果里报告并审计 |

第三行是为了堵一条提权路径：`asset.write`/`asset.import` 豁免只读且是低风险，如果允许它们把一台手工设备的 IP 或主机名改进某条允许规则里，就等于绕过了授权确认。

`SetAuthorized(ids, true)` 的具体含义：给这些资产写入 `kind='asset', effect='allow'` 行（原有的显式排除行被替换）。如果某台设备仍被别的排除规则或域闸门挡住，预览里标出「授权后仍不在范围内」及原因，不静默成功。`SetAuthorized(ids, false)`：删除显式允许行；若设备仍被范围规则覆盖，预览提示，并提供「改为显式排除」。

`mcp:*` 与 `system` 永远拿不到 `asset.authorize`（高风险且无确认框，现有逻辑直接拒绝）；P6 的 MCP 拒绝清单里再加上 `asset.deauthorize`，与 `asset.write/sync/import` 同列。

### 4.2 预览 → 提交

沿用 CSV 导入的 `ExpectDigest`：

1. 页面调预览（`AuthorizePreview` / `PreviewScope`），Go 返回本次变更后**新获授权**与**失去授权**的设备清单（主机名、域、OU、IP、是否域控、来源）与摘要 `digest = SHA-256(变更定义 + 排序后的受影响资产 ID)`。预览本身是只读动作（`asset.read`）。
2. 页面展示完整清单（虚拟滚动），操作员点提交时带回 `expectDigest`。
3. Go 在提交时**重新计算**受影响集合；摘要不一致（期间有同步或别的变更）→ 返回 `asset.scope_stale`，页面要求重新预览。一致才构造 Guard 请求、弹原生确认框。

`digest` 只是乐观并发校验，不是确认凭证：确认仍然只发生在 Go 侧的原生框里，页面拿到或伪造 digest 都跳不过它。

### 4.3 原生确认框展示什么

复用 `access.Request` 现有字段，不改 `platform` 的渲染逻辑：`Targets` 填新获授权设备的主机名（**域控排在最前**，保证落在可见的前几项里），`TargetsTotal` 是总数，`Digest` 与页面显示的一致，`Risks`/`RisksEN` 用常量模板逐条列出，`Reconfirm` 提供第二级。

```
┌ 确认高风险操作 (1/2) ───────────────────────────────┐
│ 动作：asset.authorize                               │
│ 发起者：local:operator                              │
│ 风险：高                                            │
│ 风险项：                                            │
│   ! 授权后可对这些设备探测、建立远程会话并执行命令  │
│   ! 其中 2 台是域控制器                             │
│   ! 规则 OU=Workstations,DC=corp,DC=example 会自动  │
│     覆盖以后同步进来的匹配设备                      │
│   ! 同时把域 corp.example 纳入远程管理范围          │
│ 目标：共 146 台                                     │
│   · DC01                                            │
│   · DC02                                            │
│   · FIN-WS-0001                                     │
│   · FIN-WS-0002                                     │
│   · FIN-WS-0003                                     │
│   …以及另外 141 项                                  │
│ 摘要：3f9a1c0be27d…                                 │
│                                                     │
│ 此操作会写入审计日志。              [取消] [确认]   │
└─────────────────────────────────────────────────────┘

┌ 确认高风险操作 (2/2) ───────────────────────────────┐
│ 再次确认：授权 146 台设备的远程管理                 │
│   ! 包含 2 台域控制器                               │
│   ! 该规则对今后新增的匹配设备自动生效，直到被删除  │
│ 目标：共 146 台 …（同上）                           │
│                                      [取消] [确认]  │
└─────────────────────────────────────────────────────┘
```

风险项按实际情况出现：含域控、规则型授权（对未来设备生效）、范围很宽（域根 DN、IPv4 前缀短于 `/16`、主机名模式字面字符很少）、同时打开域闸门、目标里有已禁用的计算机账户。主机名经 `sanitize`（现有逻辑）后显示。

审计：判定与结果两段照常；detail 记变更定义、受影响数量、`digest`，以及新获授权与失去授权的资产 ID **全量**（事后无法由规则加当时的台账可靠复原）。主机名不属于敏感属性。

## 5. 界面

设计稿里已经画了的直接照做；没画的在下面给草图，**实现前先在 #26/#30 里把缺口提给设计**（AGENTS.md「界面规范」），不自行发明样式。文案全部走 `frontend/src/i18n` 两份；主机名、DN、IP 等目标环境数据按纯文本渲染、不翻译。

| 位置 | 设计稿 | 归属 |
| --- | --- | --- |
| 设置 →「项目与范围」（Projects and scope） | `design/mockups/settings.html` 只有导航项，内容**没画** → 草图 5.1 | #26（PR-B） |
| 新增规则对话框与影响预览 | **没画** → 草图 5.2 | #26（PR-B） |
| 授权确认对话框（页面内完整清单，之后才是原生框） | 版式参照 `07-tasks-batch-confirm`；内容见草图 5.3 | #26（PR-B），做成可复用组件 |
| Computers 台账页：Authorisation 列（In scope / Out of scope）、「Out of scope」视图 | `05-computers`、`design/mockups/computers.html` 已画 | #30；P3 不出现「Needs approval」（属于 P5 审批） |
| Computers 批量操作条里的「授权…」「撤销授权」 | 批量条已画，但**没有这两个按钮** → 草图 5.4 | #30，调用 #26 的组件与 IPC |
| 计算机详情：头部授权徽标、Overview 的 Authorisation 卡片（"In scope · by rule OU=…"） | `06-computer-overview`、`computer-detail.html` 已画 | #30；数据来自 #26 的 `AssetService.Scope(id)`。卡片里的授权单号/签署人/有效期属于 P5，P3 不显示 |
| 远程入口被拒时的错误态 | UI-DESIGN「Not allowed」三种原因已有文字规范 | #26 提供 `access.out_of_scope` 的文案与出路（「去项目与范围」）；各入口页面在 #29/#30 接入 |

### 5.1 设置 →「项目与范围」

```
项目与范围
远程探测与连接只对下面范围内的设备生效。范围之外的设备看得到，但远程操作会被拦截。

域                                                       远程管理
┌──────────────────────────────────────────────────────────────────┐
│ corp.example      已同步 1,284 台 · 范围内 146 台      [● 已纳入] │
│ lab.example       已同步 37 台 · 范围内 0 台           [○ 未纳入] │
└──────────────────────────────────────────────────────────────────┘

范围规则                                                  [+ 新增规则]
┌────┬────────────┬──────────────────────────────────┬────────┬────────┬───┐
│效果│ 类型       │ 匹配                             │ 域     │命中设备│   │
├────┼────────────┼──────────────────────────────────┼────────┼────────┼───┤
│允许│ OU 子树    │ OU=Workstations,DC=corp,DC=exam… │ corp   │ 142    │ 删 │
│允许│ 主机名     │ fin-ws-*                         │ corp   │ 31     │ 删 │
│排除│ IP/CIDR    │ 10.20.99.0/24                    │ 全部   │ 3      │ 删 │
│允许│ 按资产     │ 4 台设备                [查看]   │ —      │ 4      │   │
│允许│ OU 子树    │ OU=Kiosks,DC=corp,DC=example     │ corp   │ 0 ⚠    │ 删 │
└────┴────────────┴──────────────────────────────────┴────────┴────────┴───┘
⚠ 没有设备命中：OU 可能已改名或移动，规则不会跟随。

只读模式下：新增允许规则、纳入域的按钮禁用并说明原因；删除允许规则、新增排除规则仍可用。
```

### 5.2 新增规则

```
┌ 新增范围规则 ────────────────────────────────────────────┐
│ 效果   (●) 允许   ( ) 排除                               │
│ 类型   [ OU 子树 ▾ ]   域 [ corp.example ▾ ]             │
│ 匹配   [ OU=Workstations,DC=corp,DC=example          ]   │
│ 说明   [ 授权依据（可选）                            ]   │
│                                                          │
│ 影响预览                                                 │
│   新获授权 142 台（含 0 台域控）                [查看清单]│
│   失去授权 0 台                                          │
│   ! 以后同步进来、位于该 OU 下的设备会自动获得授权       │
│                                         [取消] [继续…]   │
└──────────────────────────────────────────────────────────┘
```

「继续…」进入 5.3；格式不合法或过宽（`*`、`/0`）的模式在这里就给出错误，不进入确认。

### 5.3 授权确认（页面内）

```
┌ 授权 146 台设备的远程管理 ───────────────────────────────┐
│ 依据：规则 OU=Workstations,DC=corp,DC=example（允许）    │
│ 摘要：3f9a1c0be27d…   ← 与系统确认框里显示的一致         │
│ ┌────────────┬───────────────┬─────────────┬──────────┐  │
│ │ 主机名     │ OU            │ IP          │ 备注     │  │
│ │ DC01       │ Domain Contr… │ 10.20.0.10  │ 域控制器 │  │
│ │ FIN-WS-0001│ Finance       │ —           │          │  │
│ │ …（完整清单，可滚动、可筛选）                       │  │
│ └────────────┴───────────────┴─────────────┴──────────┘  │
│ 3 台授权后仍不在范围内：被规则「排除 10.20.99.0/24」挡住 │
│ 接下来会弹出两次系统确认框。                             │
│                                     [取消] [授权…]       │
└──────────────────────────────────────────────────────────┘
```

### 5.4 Computers 批量操作条（#30 实现时接入）

```
6 selected │ ● 4 online ○ 1 offline ◌ 1 directory only │ ⚠ 2 台不在授权范围内，远程操作会跳过
                      [Clear] [Tag] [Favourite] [Export] [授权…] [撤销授权] [Open terminals] [Run task…]
```

「授权…」只对选中里未授权的设备生效并进入 5.3；未授权行的远程入口（Probe / Open terminal / Run task）禁用并给出原因与出路。

## 6. 改哪些模块、复用什么

| 模块 | 改动 | 复用（不另起一套） |
| --- | --- | --- |
| `internal/store` + `migrations/sqlite` + `sqlite` + `storetest` | 新迁移；`ScopeRepo`（规则与域闸门的增删查）；`AssetRepo` 新增只写目录来源列的 `UpdateDirectory` 与只写授权状态的方法，`Update` 不再写 `authorization` | 现有 `InTx`、迁移机制、`storetest` 的仓库契约测试 |
| `internal/access` | `ActionSpec.Remote`、两个新动作、范围判定纯函数（`scope.go`）、`check()` 新步骤、`AuthorizeDial`/`StillInScope`/`PartitionInScope`、错误码 `access.out_of_scope` | `Request.Reconfirm` 两级确认、`Targets/TargetsTotal/Digest/Risks`、`Reject`、确认后复判只读、确认限流与冷却、`accesstest` |
| `internal/service/asset` | `scope.go`：规则管理、`SetAuthorized`、预览、重算、撤销通知；`sync.go` 改用 `UpdateDirectory` 并在一轮结束时重算；`Create/Update/Import` 加「会不会落入范围」的判断 | `write()` 的 Guard 包装、CSV 导入的 `ExpectDigest` 做法、`normIP`/`validHostname`、同步的收尾复核 |
| `internal/service/domain` | 删除域的事务里清掉该域资产的 `kind='asset'` 行并通知撤销 | 现有 `OnChange` 钩子 |
| `internal/ipc` | `AssetService.SetAuthorized / AuthorizePreview / Scope`；`AccessService.ListScopes / PreviewScope / AddScope / RemoveScope / SetDomainScope`（ARCHITECTURE §7.1 已把「授权清单」划给这两个服务）；`surface_test.go`、`docs/ipc.md` 同步 | `AppError` 编码、现有 `access:changed` 事件（范围变更后发它，不新增事件） |
| `internal/platform` | **不改**。确认框渲染已满足需要 | `NativeConfirmer`、`sanitize` |
| `internal/audit` / `internal/redact` | 不改；范围相关 detail 不含敏感属性 | 两段式审计 |
| `internal/session` | **不改** | `Manager.RecycleWhere` |
| `internal/app` | 接线：`OnScopeRevoked` → 远程会话回收（#27 在的话） | `Domain.OnChange` 的同款写法 |
| `internal/archtest` | 现有分层检查应继续通过（`access` 不得导入 `service/*`）；不新增包 | —— |
| `frontend` | 设置页「项目与范围」小节、规则对话框、授权确认组件、`access.out_of_scope` 与 `asset.scope_*` 错误文案（两份 i18n，键集合一致） | `VirtualList`、`ErrorState`、`Notice`、`toAppError`、现有设置页结构 |
| 文档 | ARCHITECTURE §3.1（第 2 步、动作表）、§5.2、§7.1、§8.3、§13.1、§14；`docs/ipc.md`；HANDOFF 的 #24 行里关于同步连接的表述（#91 N3） | —— |
| `protocol/*` | **不改**。`Target.Addr` 已支持钉住地址 | —— |

不引入新依赖（`net/netip`、`crypto/sha256` 都在标准库）。

## 7. 边界情况

### 7.1 同步与授权并发（#91 N1）

- 根因是同步用内存里的旧行整行写回。修法：同步只调 `UpdateDirectory`，它的 `UPDATE` 语句只列目录来源列（`hostname, fqdn, ou, dn, sid, os, os_version, last_logon, domain_id, domain_name, dir_*`）；`authorization` 与 `note` 不在任何同步语句里。
- `field_meta` 是整列 JSON，同步与手工编辑都会写它——实现时核对是否存在同类覆盖；有的话改成按键合并（`json_set`）或拆列，并在 PR-0 里一并修。
- 必须有的测试：在假 `Directory.Search` 的回调里（即同步读完旧行之后、写回之前）撤销授权并改备注，同步结束后断言仍是未授权、备注是新值。
- 同步一轮结束后做一次范围重算；期间物化列可能短暂滞后，但 Guard 是实时判定，不会因此放行。

### 7.2 域删除与重建

- 删域：`domain_scopes` 与绑定该域的规则级联删除。资产保留为孤儿（`domain_id` 置空），在**同一事务**里删除这些资产的 `kind='asset'` 行并把物化列置为未授权，随后通知撤销（关闭会话）。用 Go 里的显式事务做，不用触发器。
- 同名域重新加入：#24 的孤儿认领（核对域 SID）照旧把授权重置；规则已不存在，域闸门也要重新打开。**授权、规则、域闸门都不随重建继承**，需要重新授权。认领分支再清一次 `kind='asset'` 行作为第二道保险。
- 域 SID 不一致的孤儿不认领（现状），它们保持未授权。顺带做 #91 N2/N3：告警聚合成一条、集成用例断言真实域 SID、`sameDomainSID` 换成 `secdesc.SplitDomainSID`。

### 7.3 资产身份变化

- 目录设备改名、移动 OU：身份是 `objectGUID`，显式授权行保留；OU/主机名规则按新事实重新判定（移出范围 → 撤销并断开会话）。
- 手工设备被同名目录对象认领（`sync.go` 现有分支）：身份从「操作员录入的一台主机」变成「目录里的对象」，**显式授权作废**，按规则重新判定。
- 已显式授权的手工设备被改了主机名、FQDN 或 IP：授权是针对「那台主机在那个地址」给的，**显式授权作废**并提示重新授权；改备注、标签、收藏不影响。
- 目录里已删除（`dir_state='deleted'`）：判定为未授权并断开会话；显式授权行保留，同一对象从回收站恢复后重新生效。删除后新建的同名计算机是新的 GUID、新的资产，不继承。
- 计算机账户被禁用：不自动改变授权，确认清单里标出。

### 7.4 主机名模式

- 大小写不敏感；尾部的 `.` 去掉；不含 `.` 的模式只比短主机名、含 `.` 的只比 FQDN，两者不混用。
- 通配符不跨标签；非 ASCII 主机名先转成 A-label 再比较，转换失败的不匹配。
- 资产没有 FQDN 时，含 `.` 的模式不匹配它。
- 规则未绑定域时对项目内所有设备生效（含手工设备）；确认框里明确写出这一点。

### 7.5 IP

- **冲突**：两台资产记录了同一个 IP（DHCP 复用、手工录入重复）——CIDR 规则对两者一视同仁；按资产的授权不会因为 IP 相同而「传染」。拨号判定时，如果实际 IP 与另一台**被排除规则命中**的资产的台账 IP 相同，拒绝并在原因里指出冲突的设备（宁可误拦）。
- 一台设备多个地址：台账只有一个 `ip`；拨号时逐个地址判定（§2.5）。
- IPv6、IPv4 映射地址、带 zone 的链路本地地址的处理见 §2.3。

### 7.6 只读模式与写模式到期

- 只读：授权类操作被 `access.read_only` 拒绝；撤销类可用；范围内设备的远程动作是否可用由各动作自己的 `Write` 标记决定（#25/#27），与范围检查无关。
- 确认框开着的时候写模式到期：Guard 现有的「确认后复判只读」会拒绝，状态不变。
- 写模式到期**不**撤销已有授权，也不因范围原因断开会话（会话在切回只读时是否回收是 #27 按 ARCHITECTURE §3.3 的事）。授权清单存在库里，重启后仍然有效。
- 「审批人约束」打开时，`asset.authorize` 与其它高风险动作一样返回 `access.approver_required`，要等 P5 的审批流；这是现有行为，不为授权开例外。

### 7.7 MCP（P6 只读）与 `system`

- 范围检查与 Actor 无关，MCP 的 `probe`/`remote-read` 级工具对未授权设备同样被拒并审计。
- MCP 不能改范围：`asset.authorize` 因高风险无确认框被拒，`asset.deauthorize` 列入 MCP 拒绝清单。
- MCP 的只读工具可以读到授权状态（`asset.read`），返回里不含敏感属性。
- `system` 的定时探测只会碰到范围内的设备；`system` 不能授权。

### 7.8 其它

- OU 改名或移动后，规则里的 DN 不再匹配（默认拒绝方向），设置页显示「没有设备命中」的提示；不跟随 `objectGUID`。
- 规则很多或资产很多时的重算：一次事务内全量比对，规模是「资产数 × 规则数」的内存运算；实现时用台账的现有规模做一次基准，过慢再按域分批。
- 多项目（P5）：两张表都带 `project_id`，判定只取当前项目的规则；P5 的项目隔离在此基础上扩展，不需要再迁移这两张表的主体结构。

## 8. 需要负责人取舍的点

| # | 问题 | 推荐 | 备选与代价 |
| --- | --- | --- | --- |
| T1 | `assets.authorization` 的语义 | **生效状态的物化**，真相在 `host_scopes`，Guard 实时判定 | 备选：保留为「单台显式授权位」，规则另算——列表筛选与台账页的 Authorisation 列就得另想办法，且同一件事有两个真相 |
| T2 | 要不要显式排除（deny） | **要，排除优先于允许** | 备选：只做允许——「整个 OU 除了这几台」只能靠逐台枚举，演练授权里的排除条款表达不了 |
| T3 | IP/CIDR 匹配依据 | **两段判定**：清单阶段用台账 IP，拨号前用实际 IP 再判并钉住地址（§2.5）。P3 不为未授权设备做 DNS 解析，目录设备「只靠 CIDR 允许」要等有 IP 才生效 | 备选 A：只按台账 IP——DNS 一变就可能连到范围外。备选 B：允许对未授权设备做「仅 DNS 解析」来补 IP（包只发给 DNS，不碰目标）——如果要，建议作为 #25 的显式动作，不放进 #26 |
| T4 | 撤销（收紧）是否也受只读约束、要不要原生确认 | **不受只读约束、不弹原生框、只审计**——紧急止损不该被写模式到期或确认框冷却挡住。注意 #26 评论 1 的字面表述是「`SetAuthorized` 受只读约束并两级确认」，这里把它理解为针对**授权方向**，需要负责人明确认可 | 备选：两个方向都按高风险处理——规则简单，但只读模式下无法撤销 |
| T5 | `domain_scopes` 在 P3 是否生效 | **生效，作为域级闸门**：一键撤销整个域、授权的生命周期锚在域实例上（删域即作废），P5 在此基础上扩展目录写入范围 | 备选 A：只建表不使用（留一张空表）。备选 B：推迟到 P5，#26 只做 `host_scopes`，同步改 issue 与 ARCHITECTURE §5.2 |
| T6 | 范围规则对「以后同步进来的设备」是否自动生效 | **自动生效**（这正是按 OU/模式/CIDR 授权的意义），同时：确认框写明、同步结果与审计里报告「本轮因规则新获授权 N 台」 | 备选：规则只是「批量勾选器」，确认时展开成逐台授权，新设备永远要再授权一次——最贴近「新同步设备默认未授权」的字面意思，但 OU/模式规则就名存实亡 |
| T7 | 手工设备的编辑/导入让设备落入允许规则时怎么办 | **该次写入按 `asset.authorize` 处理**（要写模式 + 两级确认） | 备选：范围规则只对目录设备生效，手工设备只能按资产授权——更简单，但 CIDR 允许规则基本没有用武之地 |
| T8 | 界面归属与设计缺口 | #26 交付设置「项目与范围」小节、规则对话框、授权确认组件；Computers 台账页与详情页的入口归 #30。设置小节与批量条上的授权按钮**没有设计稿**，需要设计补图，或由负责人认可 §5 的草图按 DESIGN-SYSTEM 实现 | 备选：#26 只做后端与 IPC，界面全部并入 #30——#26 合并后在 #30 之前没有任何界面入口可以授权 |
| T9 | 授权有效期、授权单号、签署人（设计稿的 Authorisation 卡片里有） | **P3 不做**，只留一个纯文本 `note`；有效期涉及到期自动撤销与断开会话，和 P5 的项目一起做 | 备选：P3 就加 `not_after`——要多做一个到期定时器与对应测试 |

## 9. 验收标准与验证方式

对应 #26 的三条验收，加上评审登记的补充项。**不以单测通过代替实测**；标了「联合」的条目需要 #25/#27/#28 的连接器在，#26 先合并的话由后合并的 PR 补上实测并在 PR 里贴输出。

### 9.1 单元测试（`go test ./internal/access/... ./internal/store/... ./internal/service/asset/... ./internal/ipc/...`）

- **判定函数**（表驱动）：排除优先；四种规则各自的命中与不命中；域闸门未开；孤儿；目录已删除；主机名大小写、FQDN 与短名、通配符不跨标签、无字面字符的模式被拒；CIDR 的 IPv4/IPv6/映射地址、无 IP 不匹配、`/0` 被拒；DN 子树按 RDN 比较（`OU=A,DC=x` 不匹配 `OU=BA,DC=x`）。
- **Guard**：远程动作缺资产目标 → 拒绝；未授权 → `access.out_of_scope` 且审计里有一条拒绝判定；已授权 → 审计 detail 带命中规则；`mcp:*` 与 `system` 调 `asset.authorize` 被拒；只读下 `asset.authorize` → `access.read_only`、`asset.deauthorize` 放行；两级确认——假 `Confirmer` 记录到 Stage 1/2 与 2/2，任一级取消则状态不变；确认期间写模式到期 → 不生效；`AuthorizeDial` 在 DNS 指到排除网段时拒绝。
- **存储**：迁移可从上一版本升级；外键级联（删域、删资产）；唯一约束；`UpdateDirectory` 不动 `authorization`/`note`。
- **服务**：#91 N1 的并发用例（§7.1）；孤儿认领、手工设备被认领后显式授权行被清除；摘要过期返回 `asset.scope_stale`；手工设备改 IP 落入允许网段时走 `asset.authorize`；重算返回的撤销集合正确，回调被调用且真实 `session.Manager[假连接]` 里对应会话被关闭、其它会话不受影响；物化列与实时判定一致。
- **直接 IPC 调用**：不经界面，直接调绑定方法——只读模式下 `AssetService.SetAuthorized(ids, true)` 返回 `access.read_only`；写模式下假确认器拒绝则不生效。远程入口的直接 IPC 用例随各入口落地：在 `internal/ipc` 里维护一张「远程 IPC 方法 → 用未授权资产调用」的表驱动测试，并断言表里的方法集合等于 `RemoteService` 的导出方法集合（反射计算，不写死条数），新增远程方法忘了加用例就会失败。`AssetService.Probe`（#25）同理。

### 9.2 Samba AD 集成（`-tags integration`，`deploy/samba-ad`）

```sh
docker compose -f deploy/samba-ad/compose.yaml up -d --build --wait
go test -tags integration ./internal/service/asset/...
docker compose -f deploy/samba-ad/compose.yaml down -v
```

用例（确认器用测试内的自动同意实现）：

1. 同步后所有设备未授权；断言真实域 SID（#91 N2）。
2. 打开域闸门并对种子里的某个 OU 加允许规则 → 该 OU 下的设备（按真实 DN 断言）变为已授权，其它不变。
3. 用 LDAP 把其中一台计算机移到别的 OU 再同步 → 它变回未授权，撤销回调收到它的 ID。
4. 在种子里新增一台位于该 OU 的计算机再同步 → 自动获得授权，同步结果里有计数（T6）。
5. 删除域 → 规则与域闸门消失、资产成为未授权的孤儿；重新加入同名域并同步 → 孤儿被认领，仍未授权。

种子里若没有合适的 OU 与计算机对象，在 `deploy/samba-ad/seed*.sh` 里补，并更新其 README。

### 9.3 SSH 靶机容器（联合，依赖 #28 的连接器与靶机容器）

1. 建一台指向靶机的手工设备，不授权 → 连接被 `access.out_of_scope` 拒绝，审计有记录，**靶机上没有任何连接到达**（用靶机 sshd 日志，或在测试里用一个只计数 `Accept` 的本地监听器当目标来证明）。
2. 授权 → 连接成功，执行 `id` 有输出。
3. 撤销 → 已建立的会话被关闭（`remote:status` 带原因），再次执行被拒。
4. 改用 CIDR 允许规则（覆盖靶机地址）授权 → 可连接；再加一条覆盖该地址的排除规则 → 新连接在拨号前被拒，已有会话被关闭。
5. 假解析器第二次返回范围外的地址 → 重连在拨号前被拒；断言解析只发生一次、拨的是判定过的地址。

### 9.4 winhost（联合，CI `windows-latest` 本机 WinRM，依赖 #27）

与 9.3 的 1–3 相同，协议换成 WinRM（对 `localhost`）：未授权被拒且没有 WS-Man 请求发出（用只计数的本地监听器当目标来证明）→ 授权后 `hostname` 有输出 → 撤销后 shell 被关闭。CI 的 `winhost` job 目前只跑 `./internal/protocol/...`，需要由 #27 或届时的 PR 把 `./internal/service/...` 加进去。

### 9.5 winlab（本机域实验环境，不进 CI）

域成员机 + Kerberos WinRM 上重复 9.2 的第 2、3 步与 9.4。**没跑就在 PR 里明说**。

### 9.6 界面实测（PR-B）

`bun run dev` 实际操作并贴截图：设置里新增 OU 规则 → 页面内清单 → 两级原生确认框（两张截图，核对摘要一致）→ 规则生效；只读模式下授权按钮禁用且直接调用返回 `access.read_only`；撤销在只读下可用。前端单测只覆盖有行为的部分（预览过期后的重试、错误码到文案与出路的映射、只读下的禁用态），`bun run --cwd frontend test <相关文件>`。原生确认框在 Windows/macOS 上的实际外观靠 CI 产物或实机截图，不能实测的在 PR 里明说。

### 9.7 与 #26 验收条目的对应

| #26 验收 | 证据 |
| --- | --- |
| 未授权设备的探测/连接/执行全部被 Guard 拒绝并审计（含直接 IPC 调用） | 9.1 的 Guard 与直接 IPC 用例（#26 自己）；9.3、9.4 的第 1 步（联合） |
| 授权范围变更写审计 | 9.1、9.2：每次变更后查询审计表断言判定与结果两段 |
| 撤销授权后已建立的会话被关闭 | 9.1 的 `session.Manager` 用例（#26 自己）；9.3、9.4 的第 3 步（联合） |
| （评论）`SetAuthorized` 受只读约束、两级原生确认 | 9.1、9.6 |
| （评论）授权不随域重建继承 | 9.2 第 5 步 |
| （#91 N1）同步期间撤销授权，同步后仍未授权 | 9.1 的并发用例 |

## 10. 拆分与顺序

1. **PR-0：#91 遗留（N1–N3）**。`UpdateDirectory` 与同步改造、并发测试、告警聚合、真实域 SID 断言、复用 `SplitDomainSID`、HANDOFF 表述修正。不依赖任何取舍点，可以立即做，也让 #27/#28 不必担心授权位被同步写回。
2. **PR-A：范围后端**。迁移、判定函数、Guard 步骤与三个辅助方法、`asset` 服务的范围管理/预览/重算/撤销通知、域删除处理、IPC、`docs/ipc.md` 与 ARCHITECTURE 更新、9.1 与 9.2 的测试。合并时替换 #27/#28 的默认拒绝桩（若它们已合并）。
3. **PR-B：界面**。设置「项目与范围」、规则对话框、授权确认组件、错误文案与 i18n、9.6 的截图。

与并行工作的衔接：

- **#25**：注册 `asset.probe` 时置 `Remote: true`；调度器先 `PartitionInScope` 再逐台 `Check`；DNS 阶段之后调 `AuthorizeDial`。
- **#27 / #28**：连接与执行经 `Check`（资产目标）；拨号函数里「解析 → `AuthorizeDial` → 钉住地址拨号 → `StillInScope`」；注册 `OnScopeRevoked` 回调；会话键要能取出资产 ID。
- **#29**：每个 `RemoteService` 方法在 9.1 的表驱动 IPC 测试里有一行。
- **#30**：台账页的列、视图、批量条与详情卡片接入 PR-A 的 IPC 与 PR-B 的组件。
- 迁移编号：谁后合并谁顺延。
