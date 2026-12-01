# P3-4 设备授权清单与范围检查：实施计划（#26）

> 状态：**计划，尚未实现**。§8 的取舍点需要负责人确认后再开工（§10 的 PR-0 不依赖取舍，可先做）。
> 核对基准：master `5426dc7`、#100（#28 SSH 连接器，草稿）head `de21201`。
> 本文件是计划类文档：#26 合并后把结论并入 ARCHITECTURE.md（§3.1、§3.3、§5.2、§6.3、§7.1、§8.3、§13），然后删除本文件（AGENTS.md「文档不堆积」）。

## 0. 结论速览

- **谁来拦**：`access.Guard`，而且只有它。远程类 Action（会向目标设备发包的动作）在 Guard 里做范围检查，不在清单内一律拒绝并审计；UI 的禁用态只是提示，直接调 IPC 也过不去。#100 里 Guard 之外的 `remote.DeviceAuthorizer` / `DenyAll` 与拒绝码 `remote.device_not_authorized` 随 #26 删除，全程只有一个拒绝码 `access.out_of_scope`（§3.3）。
- **清单是什么**：`host_scopes`（按资产 / OU 子树 / 主机名模式 / IP·CIDR，允许或排除）加 `domain_scopes`（域级闸门）。判定规则：**域闸门未开 → 拒绝；命中任一排除 → 拒绝；命中任一允许 → 授权；否则拒绝**。
- **连到哪里由台账决定**：远程动作只接受资产 ID。拨号主机名从资产记录推导，调用方不能传主机名或地址；解析出的地址要再过一次判定并与资产记录比对，通过的地址才允许拨（§2.5）。「已授权的资产 ID + 任意地址」这条路不存在。
- **`assets.authorization` 列**：改为「生效授权状态」的物化结果，只由范围重算写入；同步、普通编辑、导入都不再写它（顺带根治 #91 N1）。Guard 判定时**实时重算**，不信物化列，所以物化列漏更新只会造成显示滞后，不会放行。
- **放宽与收紧不对称**：授权（放宽）= `asset.authorize`，受只读约束 + 两级原生确认；撤销（收紧）= `asset.deauthorize`，只读模式下也能做、不弹原生确认、照常审计。这与 #26 评论的原话有出入，见 §8 T4。
- **撤销即断开**：远程会话统一登记在 `session.Manager[remote.Session]` 里（键里带资产 ID）；范围重算给出「由授权变未授权」的资产集合，提交后按资产回收会话。会话**先登记、再复核**，拨号期间被撤销的连接不会入池（§3.4）。
- **结构上默认拒绝**：协议层的拨号入口只接受 Guard 判定后给出的地址类型（`dialaddr.Addr`，零值无效，非测试代码里只有 `internal/access` 能构造），解析也收进 Guard；`archtest` 禁止名单之外的包自行解析或拨号。以后的连接器漏标 `Remote` 或绕开 Guard，结果是拨不出去，而不是放行（§3.5）。
- **四处竞态已补**：确认框关闭后重判范围；授权提交在确认之后、写库事务里再核对摘要；会话先登记再复核；同步中途失败也重算并通知撤销（§3.2、§4.2、§3.4、§7.1）。
- **拆 3 个 PR**：PR-0（#91 遗留 N1–N3）→ PR-A（迁移、判定、Guard、结构上默认拒绝、会话登记、服务、IPC、对 #100 的必改项、测试；其中删除 `DenyAll` 的几项不可从 Guard 范围检查里拆出去，见 §10.1）→ PR-B（界面）。

## 1. 现状与约束（已核对代码）

| 事实 | 位置 | 对本计划的含义 |
| --- | --- | --- |
| `assets.authorization` 已存在，`CHECK IN ('unauthorized','authorized')`，默认 `unauthorized` | `internal/store/migrations/sqlite/0004_assets.sql` | 不改列定义（SQLite 改 CHECK 要重建表）；只改写入方 |
| `AssetRepo.Update` 覆盖整行；同步把资产读进内存后整行写回：`sync.go:326`（认领）、`:355`、`:368`、`:413/420`、`:433` | `internal/store/asset.go`、`internal/service/asset/sync.go` | #91 N1：会把撤销的授权写回；这些写回全部换掉 |
| `doSync` 中途有多处 `return res, err` | `sync.go:342-371` 等 | 「一轮结束后重算」必须用 `defer`，否则部分同步不重算 |
| 孤儿资产认领时核对域 SID 并把授权重置为未授权 | `sync.go`（认领分支） | 授权不随域重建继承——范围表沿用同一语义 |
| Guard 步骤：只读 → `Policy.Allow` → 明文 → 高风险确认（`Reconfirm` 非空则两级）→ **确认后只复判只读**（`guard.go:461`）→ 审计 | `internal/access/guard.go` `check()` | 范围检查插在只读之后、`Policy` 之前；确认后要再判一次范围 |
| `Policy.Allow(req, spec) (bool, string)` 没有 ctx、不能返回错误，拒绝码固定 `access.policy` | `guard.go` | 范围检查不塞进 `Policy`，单独一步、单独错误码 |
| 域级只读只对 `Write && Target && DomainID != ""` 的请求生效 | `guard.go` `readOnlyDenial` | Guard 给远程请求填不填 `DomainID` 会改变产品语义（T11） |
| `ActionSpec{Write, Target, ExemptGlobalReadOnly, MinRisk, AuditAllowed}`；资产写入三个动作豁免全局只读 | `internal/access/actions.go` | 新增 `Remote` 标记与两个授权动作；授权动作**不**豁免只读 |
| 原生确认框列出动作、发起者、风险项（逐条不截断）、目标数量与前 5 项、摘要前 12 位；没有超时 | `internal/platform/confirm.go` | 批量授权直接复用；确认期间状态可能变化，提交时要再核对 |
| 预览→提交用 `ExpectDigest` 核对「提交的就是预览过的那份」 | `internal/service/asset/csv.go` | 批量授权的预览/提交沿用同一做法 |
| `session.Manager[C io.Closer]`：`Get` 在拨号前就登记条目；`RecycleWhere` 连「正在拨号」的条目一起回收，拨号期间被回收的连接建成后直接关闭、不入池（`epoch` 比对） | `internal/session/session.go` | 远程会话登记直接复用它，不另写登记表；`remote.Session` 有 `Close() error`，满足 `io.Closer` |
| `netprobe.Target.Addr`、`sshx.Endpoint.Addr`、`winrm.Target.Addr` 非空时跳过 DNS 直连 | `internal/protocol/*` | 钉住地址拨号的机制是现成的。但 `Addr` 为空时协议层会**自己解析 `Host` 并拨号**（`netprobe` 的 `resolve`），连接器不经 Guard 也能拨通——协议层入口要收紧（§3.5） |
| SQLite 已开 `foreign_keys(1)`、`_txlock=immediate`，有 `Store.InTx`；删域目前**不在事务里** | `internal/store/sqlite/sqlite.go`、`internal/service/domain/domain.go:193` | 可以用外键级联；删域要改成事务（§7.2） |
| 前端还没有资产台账页（`Computers.tsx` 目前是目录对象页） | `frontend/src/pages` | 台账页入口属于 #30；#26 的界面范围见 §5 |

**#100（#28）已推送并定义了契约**，与本计划直接相关的现状：

| #100 现状 | 位置（#100 `de21201`） |
| --- | --- |
| 契约包 `internal/remote` 不依赖业务、权限与存储；含 `Session`/`Shell`，以及 `Device{AssetID 可空, Host, Port}`、`DeviceAuthorizer.Authorized(ctx, projectID, Device) (bool, error)`、默认实现 `DenyAll` | `internal/remote/remote.go:57-74` |
| `sshconn.Connect` 先调 `devices.Authorized`，不通过就 `Guard.Reject(..., "remote.device_not_authorized", …)`，再 `Guard.Check(remote.ssh_connect)` | `internal/service/sshconn/sshconn.go:28,111-129` |
| `Target{ProjectID, AssetID 可空, Host, Port}` 的 `Host` 由调用方给；`ConnectInput.Addr` 可覆盖 DNS；请求的 `TargetType` 是 `"ssh"`，`TargetID` 是资产 ID 或 `host:port` | `sshconn.go:66-71,96-100,116-118,150-155` |
| `Connect` 直接把 `remote.Session` 交给调用方，**没有会话登记**；`guarded.Exec/Shell` 每次只过 `Guard.Check(remote.exec/shell)` | `sshconn.go:111-148`、`session.go:33-61` |
| 已注册动作：`remote.ssh_connect`（低风险，不受只读约束）、`remote.exec` / `remote.shell`（`Write+Target`）、`remote.ssh_hostkey_trust/replace/forget`（高风险）。`forget` 是纯本地操作，不向目标发包 | `internal/access/actions.go` |
| 迁移 `0005_ssh_known_hosts.sql`；已知主机按（项目, `host:port` 字面值）记录 | `internal/store/migrations/sqlite/` |
| `sshconn` 还没有接进组合根与 IPC（随 #29/#30 绑定）；SSH 靶场 `deploy/ssh-lab` | `internal/app`、`deploy/ssh-lab` |

#25、#27 目前没有已推送的分支。#100 合并之前，`DenyAll` 的签名就是事实标准；对齐办法与由谁落地见 §3.3 与 §10.1。

来自 #26 评论的硬约束：`SetAuthorized` 是独立高风险动作，受只读约束并走两级原生确认，不得复用 `asset.write` 的只读豁免；资产改挂新域时授权与范围作废；#91 N1 必须在 #26 之前或之内修掉。

## 2. 数据模型与语义

### 2.1 迁移（`NNNN_scopes.sql`，取合并时的下一个可用编号；#100 已占用 `0005`）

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
    domain_id   TEXT REFERENCES domains(id) ON DELETE CASCADE,   -- ou 必填；hostname/cidr 可空（空 = 项目级）；asset 一律为空
    asset_id    TEXT REFERENCES assets(id) ON DELETE CASCADE,    -- 仅 kind='asset'
    pattern     TEXT NOT NULL DEFAULT '',                        -- ou：规范化 DN；hostname：小写通配；cidr：规范化前缀
    note        TEXT NOT NULL DEFAULT '',                        -- 授权依据/说明，纯文本
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    CHECK ((kind = 'asset') = (asset_id IS NOT NULL)),
    CHECK ((kind = 'asset') = (pattern = '')),
    CHECK (kind <> 'ou' OR domain_id IS NOT NULL),
    CHECK (kind <> 'asset' OR domain_id IS NULL)
);
CREATE UNIQUE INDEX host_scopes_asset ON host_scopes(project_id, asset_id) WHERE kind = 'asset';
CREATE UNIQUE INDEX host_scopes_rule  ON host_scopes(project_id, kind, effect, IFNULL(domain_id, ''), pattern) WHERE kind <> 'asset';
CREATE INDEX host_scopes_project ON host_scopes(project_id);
CREATE INDEX assets_ip ON assets(project_id, ip) WHERE ip <> '';
```

- 规则**不可编辑**：改 = 删 + 建。这样每次变更要么纯收紧、要么纯放宽，审计与确认都简单。
- 每台资产最多一条 `kind='asset'` 行（要么显式允许，要么显式排除）。
- `kind='asset'` 行的 `domain_id` 一律为空（有 CHECK）：删域时它们**不会**被外键级联删掉，由 §7.2 的删域事务显式清理——只有这一种做法。绑定域的 `ou`/`hostname`/`cidr` 规则与 `domain_scopes` 靠外键级联消失。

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

「按资产授权」与「按范围授权」是同一张表里的不同 `kind`，关系就是上面第 2、3 步：**排除优先，其次命中任一允许即授权**。

**手工设备只能按 `asset` 或 `cidr` 获得授权**（T10）：手工设备没有域，不过第 1 步；它的主机名是操作员自己填的，不证明身份，所以 `hostname` 的**允许**规则不适用于手工设备（`ou` 规则本来就匹配不到没有 DN 的设备）。**排除**规则对手工设备照常适用——收紧方向，多拦无害。

### 2.3 各类规则怎么匹配

| kind | 匹配 | 规范化与校验 |
| --- | --- | --- |
| `asset` | `asset_id` 相等 | —— |
| `ou` | 仅目录设备；规则的 `domain_id` 与资产相同，且资产 DN 位于规则 DN 的子树内（按 RDN 逐段比较，不做字符串后缀匹配） | 用现有 DN 解析规范化后存；属性名与值大小写不敏感；必须落在该域的 `naming_contexts` 内；允许任意容器 DN（含 `CN=Computers`、域根） |
| `hostname` | 允许规则仅目录设备；规则 `domain_id` 为空或与资产相同；模式**不含 `.`** 时比对短主机名，**含 `.`** 时比对 FQDN | 只支持 `*`、`?`，不支持正则；ASCII 小写折叠，去尾部 `.`；`*` 与 `?` **不跨 `.`**（`*.corp.example` 匹配 `ws01.corp.example`，不匹配 `a.b.corp.example`）；拒绝没有字面字符的模式（`*`、`*.*`、`??`） |
| `cidr` | 规则 `domain_id` 为空或与资产相同；资产 IP 落在前缀内；**资产没有 IP 时不匹配** | `netip.ParsePrefix(...).Masked()` 规范化；单个 IP 存成 `/32` 或 `/128`；IPv4 映射的 IPv6 先还原；拒绝带 zone 的地址与 `/0` |

### 2.4 `assets.authorization` 是物化的生效状态

- 值仍是 `unauthorized` / `authorized`，含义改为「按 §2.2 用台账里记录的事实算出来的结果」。列表筛选、分组、台账页的 Authorisation 列继续直接读它。
- **只有一个写入方**：`asset` 服务的范围重算。它在一个事务里读规则与资产、写回有变化的行，并返回 `{Granted, Revoked []资产 ID}`。
- **Guard 不读这一列**，每次检查用同一个判定函数实时算（一行资产 + 项目规则，本地 SQLite 读取，量级很小；先不加缓存——缓存失效出错就是放行错误）。测试里断言「物化列与实时判定一致」。
- **改判定输入的写入只有一个入口**。撤销通知靠重算前后的对比得出，所以任何绕过重算就改了判定输入的路径都不会触发断开会话（只能等清扫兜底）。做法：`asset` 服务提供 `scopeTx(ctx, fn)`——开事务、执行 `fn`、同一事务里重算、提交后发撤销通知。`ScopeRepo` 的全部写方法，以及会改判定输入列的资产写入（新建、编辑、导入、删除、同步的目录字段更新、域删除的清理）只在 `scopeTx` 里调用。约定测试：用一个包装 `store.Store` 的测试替身跑遍 `asset` 与 `domain` 服务的全部写方法，断言「写了 `assets` 的判定输入列、`host_scopes` 或 `domain_scopes` ⇒ 同一事务里重算过」；新增写方法没接重算就会失败。
- 物化列显示「范围内」但拨号时因实际地址被拒（§2.5），是预期行为；错误文案要说明是「地址不符」而不是「设备未授权」。

### 2.5 拨号目标只从资产记录来（T12、T15）

范围判定针对的是**资产**；要让它有意义，实际连接的必须就是这台资产。规则如下。

**主机名与地址的来源**

- 远程动作的入参只有资产 ID、端口、凭据。**没有**主机名与地址参数：#100 的 `Target.Host` 与 `ConnectInput.Addr` 从服务层入参里删除（§10.1）。协议层的 `Endpoint.Addr` / `Target.Addr` 改成必填，类型换成只有 Guard 判定后才给得出的 `dialaddr.Addr`（§3.5）。
- 拨号主机名由 Guard 从资产记录推导（`Grant.DialHost()`）：`fqdn` → 短主机名（目录设备补上所属域的 DNS 名）→ `ip`。它同时是已知主机记录、TLS 主机名校验与 Kerberos SPN 用的名字。
- 没有登记为资产的临时目标一律不能连（T14）：先登记为手工设备并授权。
- 端口由调用方选，不属于身份。已知限制：授权粒度是主机而不是端口，同一地址上靠端口转发区分的多台机器在台账里是一台。

**地址判定**：连接器在发出第一个包之前调用 `Guard.AuthorizeDial(ctx, grant)`。解析由 Guard 自己做：解析的名字就是 `DialHost()`（本身是 IP 时不解析），连接器不参与解析，也就没有机会拿别的名字的解析结果来过判定。它返回**允许拨的地址**；连接器把其中一个填进 `Addr` 直连，协议层不再解析。判定内容：

1. **与资产记录比对**
   - 手工设备且台账有 IP：只允许拨台账 IP。主机名能解析、但结果里不含台账 IP → 拒绝（原因「解析结果与登记的 IP 不一致」，出路是去改台账 IP，而改 IP 会让显式授权作废，见 §7.3）；主机名解析不出来（只是个标签）→ 拨台账 IP。
   - 手工设备没有 IP：拨解析结果，逐个过第 2 步。
   - 目录设备：主机名来自目录（`dNSHostName`），拨解析结果；台账 IP 与实际 IP 不一致时不拒绝（目录设备的 IP 多半是动态的，台账 IP 只是一次观测），在审计 detail 里记下两者。
2. **按实际地址重算**：用实际要拨的 IP 代替台账 IP 把 §2.2 重算一遍，结果仍须是已授权——DNS 指进被排除的网段会被拒；只靠 `cidr` 允许的设备，实际地址必须仍在允许的前缀内。
3. **IP 冲突**：实际 IP 等于另一台被排除规则命中的资产的台账 IP → 拒绝并指出冲突的设备（§7.5）。
4. 多条 A/AAAA 记录逐个判定，只返回通过的；一个都不过就拒绝。

拒绝一律返回 `*access.DeniedError{Code: "access.out_of_scope"}`，由调用方交给 `Grant.Finish(ctx, err, detail)` 写进结果段审计——不新增审计写入路径。`AuthorizeDial` 只接受 `Remote` 动作的 Grant。解析失败不是拒绝：返回带 DNS 阶段的结构化错误，连接器按连接失败处理（手工设备有台账 IP 时不算失败，见第 1 步）。

由此得到的行为：

- 拿着已授权资产的 ID 连不到别的机器：名字出自台账，地址出自对这个名字的解析并经过比对。
- 已建立的会话绑定在已核对过的 IP 上，不受之后的 DNS 变化影响；每次新建连接都重新解析、重新判定。
- 解析结果与台账 IP 不同**不会**自动改台账、也不会自动改授权状态；是否写回由 #25 决定，写回后照常触发重算。
- **已知限制**：LDAP 同步拿不到 IP，目录设备在 #25 落地前多数没有台账 IP，对它们「只用 CIDR 允许」在清单阶段不会生效，界面给出原因「没有已知 IP，CIDR 规则无法判定」。目录设备用 OU/主机名规则授权；CIDR 在 P3 主要用于手工设备和排除网段。是否允许对未授权设备做「仅 DNS 解析」来补 IP，见 T3。

## 3. Guard 集成

### 3.1 动作注册表（`internal/access/actions.go`）

```go
type ActionSpec struct {
    // …现有字段
    Remote bool // 远程类动作：会向目标设备发包。Guard 要求目标是台账资产且在授权清单内
}

const TargetAsset = "asset" // 远程动作统一的 TargetType；asset 服务现有请求已经在用这个值

ActAssetAuthorize   = "asset.authorize"   // {Write: true, MinRisk: RiskHigh, AuditAllowed: true}                      不豁免只读
ActAssetDeauthorize = "asset.deauthorize" // {Write: true, ExemptGlobalReadOnly: true, MinRisk: RiskLow, AuditAllowed: true}
```

- `Remote` 是**逐个动作的显式标记**，不按名字前缀推断。#100 的动作里：`remote.ssh_connect`、`remote.exec`、`remote.shell` 置 `Remote: true`；`remote.ssh_hostkey_trust/replace/forget` **不置**——`forget` 是纯本地操作，撤销授权后仍要能删旧主机密钥；`trust` 发生在连接流程内部，`replace` 取新密钥的那次握手本身走 `remote.ssh_connect`，发包的部分都已经在 `Remote` 动作之下。
- `asset.probe`（#25）、WinRM 的连接动作（#27）由各自的 PR 注册并置 `Remote: true`。
- **漏标 `Remote` 的后果必须是拨不出去，而不是放行。** 光靠 `AuthorizeDial` 只接受 `Remote` 动作的 Grant 做不到这一点：按 #100 现在的协议层，`Addr` 为空时 `sshx`/`netprobe` 会自己解析 `Host` 并拨号，一个漏标 `Remote`、主机名取自入参、又不调 `AuthorizeDial` 的连接器照样连得出去，而 `DenyAll` 删掉之后没有别的东西拦它。所以 PR-A 同时收紧协议层入口并加 `archtest`（§3.5）；收紧之后，漏标的动作拿不到可拨的地址。
- 每个连接器另配一条行为测试：对未授权资产、以及对非 `Remote` 的 Grant，注入的拨号函数被调用 0 次（#100 的 `DialFunc`/`FetchFunc` 已可注入）。它验证的是这个连接器接对了，不是防漏标的手段。
- `asset.deauthorize` 不是 `Target` 动作，域级只读拦不到它。

### 3.2 检查点（`guard.go` `check()`）

```
只读判定
→ 范围检查（新，仅 spec.Remote）：
    req.TargetType 必须是 "asset" 且 req.TargetID 非空，否则拒绝
    读取资产事实与项目规则 → 判定（§2.2）
    未授权 / 读取出错 → DeniedError{Code: "access.out_of_scope"} + 审计      // 出错一律按未授权处理
    已授权 → 命中的规则写进审计判定的 detail（scope_rule）；TargetHost 由 Guard 用资产记录填写，调用方填的值被覆盖
→ Policy.Allow → 明文 → 高风险确认
→ 确认后复判（现有：只读；新增：仅 spec.Remote 时再判一次范围）
    不通过 → access.out_of_scope，「确认期间授权已变化，操作未执行」
→ 审计判定
```

- 确认框没有超时，`Request.Risk` 又可以把任何远程动作抬成高风险，所以确认后的复判是必须的，写法照现有的「确认后复判只读」。
- 与 Actor 无关：`local:*`、`mcp:*`、`system` 走同一段代码。
- Guard **不**用资产所属的域去填 `DomainID`：域级只读只管目录写入，不拦远程执行（T11）。远程执行受不受限，由全局只读与写模式时限决定（`remote.exec/shell` 是 `Write`）。
- 错误码只有 `access.out_of_scope` 一个，对应 UI-DESIGN「Not allowed」里的第二种原因（对象在项目范围之外）；不同情形靠 `Reason` 区分（未授权 / 域不在范围内 / 地址不符 / 确认期间已变化）。

### 3.3 与 #100 对齐：给 #25 / #27 / #28 / #29 的接口

**只保留 Guard 这一套**（T13）。不新增接口类型：`sshconn` 本来就直接持有 `*access.Guard`，「窄接口」就是 Guard 上的这几个方法；`internal/remote` 保持只放会话契约，不放授权相关的东西。

```go
// internal/access
func (g *Guard) Check(ctx context.Context, req Request) (*Grant, error)
    // Remote 动作：req.TargetType = TargetAsset，req.TargetID = 资产 ID。
    // 不在清单内 → *DeniedError{Code: "access.out_of_scope"}，已写审计。
func (gr *Grant) DialHost() string
    // 从资产记录推导的拨号主机名（§2.5）。非 Remote 动作的 Grant 返回空。
func (g *Guard) AuthorizeDial(ctx context.Context, gr *Grant) ([]dialaddr.Addr, error)
    // 发包前调用：Guard 自己解析 DialHost()，返回允许拨的地址（§2.5、§3.5）。不写审计，拒绝经 Grant.Finish 记录。
func (g *Guard) SetResolver(r Resolver)
    // Resolver 只有 LookupHost（*net.Resolver 满足）；默认用系统解析器，测试注入假解析器。
func (g *Guard) StillInScope(ctx context.Context, projectID, assetID string) error
    // 不写审计的复核（类比现有的 StillWritable）：会话登记后、清扫时用。
func (g *Guard) PartitionInScope(ctx context.Context, projectID string, assetIDs []string) (in, out []string, err error)
    // 不写审计的批量划分：探测调度、批量操作条「将跳过 N 台不在范围内的设备」用。
```

与 #100 现状的差异及处理：

| #100 现状 | 对齐后 |
| --- | --- |
| `remote.Device`、`remote.DeviceAuthorizer`、`remote.DenyAll`；`sshconn.New(…, devices)` | **删除**。默认拒绝改由 Guard 保证：`Remote` 动作在规则为空时一律 `access.out_of_scope` |
| 拒绝码 `remote.device_not_authorized`（经 `Guard.Reject`） | **删除**，统一为 `access.out_of_scope`；同步删 i18n 两份的 `err.remote.device_not_authorized`、`docs/ipc.md`、ARCHITECTURE §6.3 与 HANDOFF 里对 `DeviceAuthorizer`/`DenyAll` 的描述、测试里的假授权器，删完 `grep` 旧名字 |
| `TargetType: "ssh"`，`TargetID` 是资产 ID 或 `host:port` | `remote.ssh_connect/exec/shell` 一律 `TargetType: "asset"`、`TargetID: 资产 ID`。主机密钥的三个动作指向的是已知主机记录，保持 `"ssh"` + 记录 ID |
| `Target{ProjectID, AssetID 可空, Host, Port}`、`ConnectInput.Addr` | `Target{ProjectID, AssetID 必填, Port}`；`Host` 与 `Addr` 删除（`ReplaceHostKey` 的入参同样处理）；`targetID()` 里回退到 `host:port` 的分支删除 |
| `sshx.Endpoint{Host: t.Host, Addr: in.Addr}` | `Host: grant.DialHost()`（只当名字用，协议层不解析它），`Addr:` 是 `AuthorizeDial` 返回的 `dialaddr.Addr`；`Endpoint.Resolver` 删除 |
| `Connect` 直接返回会话 | 经会话登记取得（§3.4） |

**切换时不能出现空窗**：#26 合并前 `DenyAll` 保持原样；删除 `DenyAll`、启用 Guard 范围检查、收紧协议层拨号入口（§3.5）在同一个 PR 里完成，不拆。谁来落地见 §10.1。

约定：

- 每台设备一次 `Check`：批量远程动作逐台判定、逐台审计。定时探测的放行记录量由 #25 用 `AuditAllowed: false` 控制（拒绝仍然必记）；调度器先用 `PartitionInScope` 筛掉未授权设备，不要让定时任务每轮对未授权设备刷一遍拒绝审计。
- 会话复用不免检：命中已登记的会话时，本次 `Exec`/`Shell` 仍先过 `Check`——`remote.exec/shell` 带 `Remote: true` 之后，#100 的 `guarded.Exec/Shell` 每次调用都会重新判定设备授权。

### 3.4 会话登记与撤销后关闭会话

#100 没有会话登记，`RecycleWhere` 无处可调。计划复用 `internal/session`，不另写登记表（由谁引入见 T16）：

```go
// internal/service/remote（新包；ARCHITECTURE §4 已为它留了位置）
type Key struct {
    ProjectID, AssetID string
    Proto              string // "ssh" | "winrm"
    Port               int
    CredentialID       string
}
func (k Key) String() string                      // "项目|资产|协议|端口|凭据"，与 directory 的 "域|ldap" 同一写法；各段是生成的 ID，不含 '|'
func AssetOf(key string) (projectID, assetID string)

type Sessions struct { /* pool *session.Manager[remote.Session]; guard 复核用的窄接口 */ }

// Acquire：pool.Get（拨号前就登记）→ 登记完成后 StillInScope 复核 → 不通过则 pool.Recycle(key) 并返回 access.out_of_scope。
func (s *Sessions) Acquire(ctx context.Context, k Key, fp string, dial func(context.Context) (remote.Session, error)) (remote.Session, error)
// RevokeAssets：pool.RecycleWhere(键里的资产 ∈ assetIDs, reason)，返回关闭的会话数。
func (s *Sessions) RevokeAssets(projectID string, assetIDs []string, reason string) (closed int)
func (s *Sessions) CountByAssets(projectID string, assetIDs []string) int   // 撤销预览「将断开 N 个会话」
// 另有 RecycleAll（锁屏、切回只读，ARCHITECTURE §3.3）、空闲清扫与 StillInScope 清扫。
```

撤销通知由 `asset` 服务发出，组合根接线，写法照 `a.Domain.OnChange(a.Directory.Forget)`：

```go
// internal/service/asset
func (s *Service) OnScopeRevoked(fn func(projectID string, assetIDs []string, reason string) (closed int))
// internal/app：a.Assets.OnScopeRevoked(a.Remote.RevokeAssets)
```

三道机制，以及它们各自堵住的窗口：

1. **主动回收**：`scopeTx` 提交后，把「由授权变未授权」的资产交给回调；`RecycleWhere` 关闭这些资产的会话，终端与在跑的命令随连接关闭而结束，`remote:status` 事件带原因。关闭的会话数写进这次变更的审计结果。
2. **先登记、再复核**：
   - 拨号期间被撤销：`Manager.Get` 在拨号前已登记条目，`RecycleWhere` 会连它一起回收，建成的连接按 `epoch` 不一致被直接关闭；重试拨号时拨号闭包里的 `AuthorizeDial` 会拒绝。
   - 连接建成之后、交给调用方之前被撤销：此时条目已在池里。撤销发生在复核之前 → 复核拒绝并回收；发生在复核之后 → 条目已登记，主动回收能找到它。两种顺序都不会漏。
   - 所以顺序固定为「登记 → `StillInScope` → 交出」，不能反过来。
3. **清扫兜底**：`Sessions` 定时列出存活会话的键，逐个调 `StillInScope`，不通过的回收。

实现时要处理的两点（写给引入 `Sessions` 的 PR）：

- 池里存的是协议层会话，`guarded` 包装按调用方各包一层；`guarded.Close` 只放手自己的占用，不关共享连接。
- 有打开的终端或在跑的命令时不算空闲，不能被空闲清扫回收。master 的 `Manager` 没有「占用」这个概念——`Sweep` 只看 `lastUsed`，也没有列出键的方法——所以**要给 `internal/session` 加两个通用的小接口**（不带业务含义；LDAP 连接池不调用它们，行为不变）：
  - `Hold(key) (release func(), ok bool)`：条目的占用计数。`Sweep` 跳过占用数大于 0 的条目；`release` 时刷新 `lastUsed`，对已被回收的条目是空操作。`Recycle`/`RecycleWhere`/`RecycleAll` 不看占用——撤销、锁屏、切回只读必须能强制关闭。
  - `KeysWhere(match) []string`：列出存活条目（含拨号中的）的键，供 `CountByAssets` 与清扫兜底使用。

  不在 `Sessions` 里另记一份「键 → 引用数」的表：那是第二份登记，要和 `Manager` 的回收、拨号失败、代际更替逐条路径对齐，容易漂。

不登记的连接：`ReplaceHostKey` 取主机密钥的握手是一次性的，取完即关，不进池；它同样要过 `Check(remote.ssh_connect)` 与 `AuthorizeDial`。

在飞的操作会被打断（验收要求「已建立的会话被关闭」），这与写模式到期「不打断已放行的动作」不同；被打断的动作在 `Grant.Finish` 里记失败与原因。

### 3.5 结构上默认拒绝：没有 Guard 给的地址就拨不出去

`DenyAll` 删掉以后，「默认拒绝」不能只靠后来的每个连接器都记得标 `Remote: true`、都记得用 `DialHost()`。PR-A 把它做进结构里，分下面几块。

**1. 地址类型**

```go
// internal/dialaddr（新，叶子包，只依赖标准库；access 与 protocol/* 都导入它，protocol/* 仍然不依赖 access）
type Addr struct{ /* 字段不导出；零值无效 */ }
func (a Addr) IP() netip.Addr
func (a Addr) Valid() bool
func Authorized(ip netip.Addr) Addr // 唯一的构造入口
```

包外写不出非零的 `Addr` 字面量。Go 没有办法让编译器限定「只有某个包能调用 `Authorized`」，这一条交给 `archtest`（第 4 块）。

**2. 协议层的拨号入口只收这个类型**

| 位置 | 改动 |
| --- | --- |
| `protocol/netprobe` | 新增 `ConnectAddr(ctx, addr dialaddr.Addr, port, timeout, report)`：不解析，零值直接报错、不发包。现有的 `Connect(ctx, resolver, Target)` 保留给目录侧（`ldapx` 连域控、`kerb` 找 KDC），目标来自域配置，不是资产 |
| `protocol/sshx`（#100） | `Endpoint.Addr` 改为 `dialaddr.Addr`、必填；删除 `Endpoint.Resolver`；`Dial`/`FetchHostKey` 改走 `ConnectAddr`。`Host` 只当名字用（已知主机记录的键） |
| `protocol/winrm` | `Target.Addr` 改为 `dialaddr.Addr`、必填；HTTP 传输的 `DialContext` 不看 `net/http` 传进来的地址，固定经 `ConnectAddr` 拨钉住的那个；`Host` 只用于 URL、TLS 主机名校验与 SPN |
| #25 的探测 | TCP 与握手阶段走 `ConnectAddr`；DNS 阶段就是 `AuthorizeDial` |

**3. 解析收进 Guard**：`AuthorizeDial(ctx, grant)` 自己解析 `DialHost()` 并判定（§2.5），是远程一侧唯一做解析、唯一调用 `dialaddr.Authorized` 的地方。连接器既不解析，也造不出地址。

**4. `archtest`（按现有 `policy_test.go` 的写法：扫描非测试源文件，并在 `TestPolicyCheckersCatchViolations` 里种入违例做自检）**

- **构造入口**：非测试文件里，`dialaddr.Authorized` 只能出现在 `internal/access`。测试文件可以调用（协议层的 `integration`/`winhost` 测试要自己造地址）。
- **不得自行解析或拨号**：`net` 包的拨号与解析入口（`Dial*`、`Dialer`、`Lookup*`、`Resolver`、`DefaultResolver`）、`netprobe.Connect`、`netprobe.Resolver`，以及第三方库自带的拨号入口（`ssh.Dial`、`net/http` 的默认客户端与默认传输），只允许出现在一份**显式名单**里的包。名单按 PR-A 当时的代码列出并逐项写明理由，现状是 `protocol/netprobe`、`protocol/ldapx`、`protocol/kerb`（目录侧）与做解析的 `internal/access`。名单之外一律禁止，**新加的连接器包默认就在禁止之列**；往名单里加包是一处评审看得见的改动。
- **叶子包**：`internal/dialaddr` 只导入标准库（加进现有的导入规则表）。

**这样能保证什么**

| 以后的连接器出了什么错 | 结果 |
| --- | --- |
| 动作漏标 `Remote: true` | `Check` 不做范围检查，但 `AuthorizeDial` 拒绝非 `Remote` 的 Grant → 拿不到地址 → 协议层入口调不了。表现是连接必然失败，第一次跑测试就会发现 |
| 不调 `Check`/`AuthorizeDial`，主机名取自入参 | 没有 `dialaddr.Addr`，协议层入口调不了；自己解析或拨号 → `archtest` 失败 |
| 自己构造地址 | `archtest` 失败 |
| 新增一个协议包并在里面直接拨号 | 不在名单里 → `archtest` 失败 |

**不能保证的**：这是「编译器 + CI 检查」，不是纯类型系统的保证。用 `reflect`/`unsafe` 伪造地址、用 `os/exec` 调外部客户端、引入一个自带拨号入口而又不在禁止清单里的新依赖、或者直接改 `archtest` 的名单，都绕得过去；这些都是评审里看得见的改动，新增网络类依赖时要同步补禁止清单（AGENTS.md 已要求新增依赖在 PR 里说明）。

## 4. 授权、撤销与确认

### 4.1 操作与动作的对应

| 操作 | 效果 | 动作 | 只读模式 | 确认 |
| --- | --- | --- | --- | --- |
| `SetAuthorized(ids, true)`、新增允许规则、删除排除规则、打开域闸门 | 放宽 | `asset.authorize` | 拒绝 | 两级原生确认 |
| `SetAuthorized(ids, false)`、新增排除规则、删除允许规则、关闭域闸门 | 收紧 | `asset.deauthorize` | 允许 | 不弹原生框；页面内确认，列出「将断开 N 个会话」；审计 |
| 手工设备新建/编辑、CSV 导入，**且会使设备由未授权变为已授权** | 放宽 | 该次写入改按 `asset.authorize` 过 Guard | 拒绝 | 两级原生确认 |
| 同步导致设备落入/移出范围 | 目录事实变化 | 仍是 `asset.sync`（`system`/操作者） | 不受限 | 无；结果里报告并审计 |

第三行是为了堵一条提权路径：`asset.write`/`asset.import` 豁免只读且是低风险，如果允许它们把一台手工设备的 IP 改进某条 `cidr` 允许规则里，就等于绕过了授权确认。（采用 T10 之后，手工设备只会因 IP 落入 `cidr` 允许规则；主机名不再有影响。）

`SetAuthorized(ids, true)` 的具体含义：给这些资产写入 `kind='asset', effect='allow'` 行（原有的显式排除行被替换）。如果某台设备仍被别的排除规则或域闸门挡住，预览里标出「授权后仍不在范围内」及原因，不静默成功。`SetAuthorized(ids, false)`：删除显式允许行；若设备仍被范围规则覆盖，预览提示，并提供「改为显式排除」。

`mcp:*` 与 `system` 永远拿不到 `asset.authorize`（高风险且无确认框，现有逻辑直接拒绝）。MCP 不得调用 `asset.deauthorize` 这一条属于 P6 的 MCP 拒绝清单：master 上还没有 `internal/mcpserver`，由 P6 落地，#26 不动它。

### 4.2 预览 → 提交

沿用 CSV 导入的 `ExpectDigest`，并在确认之后再核对一次：

1. 页面调预览（`AuthorizePreview` / `PreviewScope`），Go 返回本次变更后**新获授权**与**失去授权**的设备清单（主机名、域、OU、IP、是否域控、来源）与摘要 `digest = SHA-256(变更定义 + 排序后的受影响资产 ID)`。预览本身是只读动作（`asset.read`）。打开域闸门的预览要单独标出「因项目级规则将自动获授权」的设备（§7.2）。
2. 页面展示完整清单（虚拟滚动），操作员点提交时带回 `expectDigest`。
3. 提交时先重算一次受影响集合：摘要不一致就直接返回 `asset.scope_stale`，不弹确认框（只是为了早失败）。
4. 过 Guard（放宽类弹两级原生确认框）。
5. **确认之后、在写库的 `scopeTx` 事务里再算一次受影响集合与摘要**。不一致（确认框挂着的时候有同步或别的变更）→ 回滚，什么都不写，`Grant.Finish` 记 `asset.scope_stale`，页面要求重新预览。一致才写入。

第 5 步是权威校验：SQLite 用 `_txlock=immediate`，写事务互斥，事务里算出的集合就是实际生效的集合。`digest` 只是乐观并发校验，不是确认凭证：确认仍然只发生在 Go 侧的原生框里，页面拿到或伪造 digest 都跳不过它。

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

风险项按实际情况出现：含域控、规则型授权（对未来设备生效）、范围很宽（域根 DN、IPv4 前缀短于 `/16`、主机名模式字面字符很少）、同时打开域闸门、项目级规则会让该域设备自动获授权、目标里有已禁用的计算机账户。主机名经 `sanitize`（现有逻辑）后显示。

审计：判定与结果两段照常；detail 记变更定义、受影响数量、`digest`，以及新获授权与失去授权的资产 ID **全量**（事后无法由规则加当时的台账可靠复原）。撤销类变更的结果段另记关闭的会话数。主机名不属于敏感属性。

## 5. 界面

设计稿里已经画了的直接照做；没画的在下面给草图，**实现前先在 #26/#30 里把缺口提给设计**（AGENTS.md「界面规范」），不自行发明样式。组件用 DESIGN.md §3 列出的现有件。文案全部走 `frontend/src/i18n` 两份；主机名、DN、IP 等目标环境数据按纯文本渲染、不翻译。

| 位置 | 设计稿 | 归属 |
| --- | --- | --- |
| 设置 →「项目与范围」（Projects and scope） | `design/mockups/settings.html` 只有导航项，内容**没画** → 草图 5.1 | #26（PR-B） |
| 新增规则对话框与影响预览 | **没画** → 草图 5.2 | #26（PR-B） |
| 授权确认对话框（页面内完整清单，之后才是原生框）、撤销确认对话框 | 版式参照 `07-tasks-batch-confirm`；内容见草图 5.3 | #26（PR-B），做成可复用组件 |
| Computers 台账页：Authorisation 列（In scope / Out of scope）、「Out of scope」视图 | `05-computers`、`design/mockups/computers.html` 已画 | #30；P3 不出现「Needs approval」（属于 P5 审批） |
| Computers 批量操作条里的「授权…」「撤销授权」 | 批量条已画，但**没有这两个按钮** → 草图 5.4 | #30，调用 #26 的组件与 IPC |
| 计算机详情：头部授权徽标、Overview 的 Authorisation 卡片（"In scope · by rule OU=…"） | `06-computer-overview`、`computer-detail.html` 已画 | #30；数据来自 #26 的 `AssetService.Scope(id)`。卡片里的授权单号/签署人/有效期属于 P5，P3 不显示 |
| 远程入口被拒时的错误态 | UI-DESIGN「Not allowed」三种原因已有文字规范 | #26 提供 `access.out_of_scope` 的文案与出路；各入口页面在 #29/#30 接入 |

`access.out_of_scope` 只有一个错误码，文案按 `Reason` 分三种，出路不同：

| 情形 | 说明文案的要点 | 出路 |
| --- | --- | --- |
| 设备不在授权范围内（含域未纳入） | 这台设备没有被授权远程管理 | 去「项目与范围」 |
| 地址不符：清单里显示「范围内」，但实际要连接的地址没有通过判定（落在排除网段、与登记的 IP 不一致、与被排除的设备地址冲突） | 设备已授权，但它现在解析到的地址不在授权范围内；同时列出登记的 IP 与实际地址 | 核对 DNS 或更新台账里的 IP（会要求重新授权） |
| 确认期间授权已变化 | 操作没有执行 | 重试 |

### 5.1 设置 →「项目与范围」

```
项目与范围
远程探测与连接只对下面范围内的设备生效。范围之外的设备看得到，但远程操作会被拦截。

域                                                       远程管理
┌──────────────────────────────────────────────────────────────────┐
│ corp.example      已同步 1,284 台 · 范围内 146 台      [● 已纳入] │
│ lab.example       已同步 37 台 · 范围内 0 台           [○ 未纳入] │
└──────────────────────────────────────────────────────────────────┘
手工设备不属于任何域：只能逐台授权，或由 IP/CIDR 规则覆盖。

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

只读模式下：新增允许规则、纳入域的按钮禁用并说明原因；删除允许规则、新增排除规则、取消纳入仍可用。
```

「纳入」一个域同样先进 5.3 的清单：如果已有不绑定域的主机名/CIDR 规则，清单里单独列出「因项目级规则将自动获授权」的设备。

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

「继续…」进入 5.3；格式不合法或过宽（`*`、`/0`）的模式在这里就给出错误，不进入确认。类型选「主机名」且效果是「允许」时，提示「只对目录同步来的设备生效，手工设备请逐台授权」；类型选「IP/CIDR」时，提示「没有已知 IP 的设备不会命中」。

### 5.3 授权确认与撤销确认（页面内）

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

确认框关闭后如果清单已经变了（期间有同步或别的变更），提交返回 `asset.scope_stale`：对话框留在原处，提示「设备清单已变化」，重新加载清单后再提交。

撤销不弹系统确认框，只有这一个页面内确认：

```
┌ 撤销 12 台设备的远程管理授权 ────────────────────────────┐
│ 依据：删除规则 fin-ws-*（允许）                          │
│ ┌────────────┬───────────────┬─────────────┬──────────┐  │
│ │ 主机名     │ OU            │ IP          │ 会话     │  │
│ │ FIN-WS-0001│ Finance       │ 10.20.4.11  │ 1 个终端 │  │
│ │ FIN-WS-0002│ Finance       │ —           │ —        │  │
│ │ …（完整清单）                                       │  │
│ └────────────┴───────────────┴─────────────┴──────────┘  │
│ ! 将立即断开 3 个远程会话，正在执行的命令会被中断。      │
│ 2 台撤销后仍在范围内：被规则「允许 OU=Finance,…」覆盖    │
│                              [取消] [撤销授权]           │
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
| `internal/access` | `ActionSpec.Remote`、`TargetAsset`、两个新动作、范围判定纯函数（`scope.go`）、`check()` 的范围检查与确认后复判、`Grant.DialHost`、`AuthorizeDial`（含解析，`SetResolver`）/`StillInScope`/`PartitionInScope`、错误码 `access.out_of_scope` | `Request.Reconfirm` 两级确认、`Targets/TargetsTotal/Digest/Risks`、确认后复判只读的写法、确认限流与冷却、`Grant.Finish` 记录拒绝、`accesstest` |
| `internal/service/asset` | `scope.go`：规则管理、`SetAuthorized`、预览、`scopeTx` 与重算、撤销通知；`sync.go` 的整行写回全部改用 `UpdateDirectory`，重算放进 `defer`；`Create/Update/Import` 加「会不会落入范围」的判断 | `write()` 的 Guard 包装、CSV 导入的 `ExpectDigest` 做法、`normIP`/`validHostname`、同步的收尾复核 |
| `internal/service/remote`（新） | `Sessions`：对 `session.Manager[remote.Session]` 的薄包装（§3.4），自己不另记登记表 | `internal/session` 的登记、拨号期间回收、空闲清扫、状态事件；`internal/remote` 的会话契约 |
| `internal/service/domain` | `Delete` 从直接调用 `Domains().Delete` 改为 `InTx`：事务内调用组合根注入的钩子（`asset` 服务清理该域资产的 `kind='asset'` 行并重算），提交后发撤销通知 | 现有 `OnChange` 钩子的接线方式 |
| `internal/remote`、`internal/service/sshconn`（#100） | 删除 `Device`/`DeviceAuthorizer`/`DenyAll` 与 `remote.device_not_authorized`；入参只留资产 ID；接入 `DialHost`/`AuthorizeDial`/`Sessions`（§3.3、§10.1） | #100 已有的 `DialFunc`/`FetchFunc` 注入点、`guarded` 包装、`deploy/ssh-lab` |
| `internal/ipc` | `AssetService.SetAuthorized / AuthorizePreview / Scope`；`AccessService.ListScopes / PreviewScope / AddScope / RemoveScope / SetDomainScope`（ARCHITECTURE §7.1 已把「授权清单」划给这两个服务）；`surface_test.go`、`docs/ipc.md` 同步 | `AppError` 编码、现有 `access:changed` 事件（范围变更后发它，不新增事件） |
| `internal/platform` | **不改**。确认框渲染已满足需要 | `NativeConfirmer`、`sanitize` |
| `internal/audit` / `internal/redact` | 不改；范围相关 detail 不含敏感属性 | 两段式审计 |
| `internal/session` | **小改**：加 `Hold`（占用计数，`Sweep` 跳过被占用的条目）与 `KeysWhere`（列出存活条目的键），都是通用接口（§3.4）。现有方法的行为不变，LDAP 连接池不受影响 | `Manager.Get/RecycleWhere/Recycle`、拨号前登记与 `epoch` |
| `internal/dialaddr`（新） | Guard 判定后才给得出的地址类型（§3.5） | —— |
| `protocol/netprobe`、`protocol/sshx`（#100）、`protocol/winrm` | 新增不解析的 `ConnectAddr`；`sshx.Endpoint.Addr`、`winrm.Target.Addr` 改为 `dialaddr.Addr` 且必填，`sshx.Endpoint.Resolver` 删除，WinRM 的 HTTP 传输固定拨钉住的地址；这两个包的集成/`winhost` 测试改为在测试文件里构造地址（§3.5） | 现有「`Addr` 非空就直连」的路径、`diag` 的阶段报告 |
| `protocol/ldapx`、`protocol/kerb` 及其余 `protocol/*` | **不改**（目录侧照旧用 `netprobe.Connect` 按主机名连接） | —— |
| `internal/app` | 接线：`Assets.OnScopeRevoked(Remote.RevokeAssets)`、删域钩子 | `Domain.OnChange` 的同款写法 |
| `internal/archtest` | 新增检查（§3.5）：`dialaddr.Authorized` 的调用方、名单之外的包不得自行解析或拨号、`internal/dialaddr` 只导入标准库；现有分层检查应继续通过（`access` 不得导入 `service/*`；`internal/remote` 不依赖权限与存储） | `policy_test.go` 的源码扫描与「种入违例」自检、`archtest_test.go` 的导入规则表 |
| `frontend` | 设置页「项目与范围」小节、规则对话框、授权确认组件、`access.out_of_scope` 与 `asset.scope_*` 错误文案（两份 i18n，键集合一致）；删除 `err.remote.device_not_authorized` | DESIGN.md §3 的 `Dialog`/`AlertDialog`、`VirtualList`、`Notice`、`ErrorState`、`toAppError`、现有设置页结构 |
| 文档 | ARCHITECTURE §3.1（范围检查步骤、动作表）、§3.3（远程会话登记）、§5.2、§6.3、§7.1、§8.3、§13.1、§14；`docs/ipc.md`；HANDOFF 的 #24 行里关于同步连接的表述（#91 N3） | —— |

不引入新依赖（`net/netip`、`crypto/sha256` 都在标准库）。

## 7. 边界情况

### 7.1 同步与授权并发（#91 N1）

- 根因是同步用内存里的旧行整行写回。修法：§1 列出的写回全部改调 `UpdateDirectory`，它的 `UPDATE` 语句只列目录来源列（`hostname, fqdn, ou, dn, sid, os, os_version, last_logon, domain_id, domain_name, dir_*`）；`authorization` 与 `note` 不在任何同步语句里。
- `field_meta` 是整列 JSON，同步与手工编辑都会写它——实现时核对是否存在同类覆盖；有的话改成按键合并（`json_set`）或拆列，并在 PR-0 里一并修。
- 必须有的测试：在假 `Directory.Search` 的回调里（即同步读完旧行之后、写回之前）撤销授权并改备注，同步结束后断言仍是未授权、备注是新值。
- **重算放在 `defer` 里**：`doSync` 无论正常结束、中途出错、因 DC 变化放弃本轮还是被取消，退出前都对已经写入的部分重算并发撤销通知（用不随调用方取消的 ctx，带超时）。否则已被部分同步移出范围的设备，会话要等清扫才断开。同步期间物化列可能短暂滞后，但 Guard 是实时判定，不会因此放行。

### 7.2 域删除与重建

- 删域（`service/domain.Delete` 改为事务，§6）：`domain_scopes` 与绑定该域的规则由外键级联删除；资产保留为孤儿（`domain_id` 置空）；**同一事务**里删除这些资产的 `kind='asset'` 行并重算（物化列置为未授权）；提交后通知撤销（关闭会话）。用 Go 里的显式事务做，不用触发器。
- 同名域重新加入：#24 的孤儿认领（核对域 SID）照旧把授权重置，认领分支再清一次 `kind='asset'` 行作为第二道保险。
- **哪些不随重建继承、哪些保留**：按资产的授权、绑定该域的规则、域闸门——都不继承，需要重新授权。`domain_id` 为空的**项目级** `hostname`/`cidr` 规则与域无关，会保留下来：重建后只要域闸门还关着，被认领的资产就仍是未授权；重新打开域闸门时，匹配这些规则的设备会立刻获得授权。开闸门是 `asset.authorize`（两级确认），它的预览必须单独列出「因项目级规则将自动获授权」的设备，确认框的风险项里也写明。
- 域 SID 不一致的孤儿不认领（现状），它们保持未授权。顺带做 #91 N2/N3：告警聚合成一条、集成用例断言真实域 SID、`sameDomainSID` 换成 `secdesc.SplitDomainSID`。

### 7.3 资产身份变化

- 目录设备改名、移动 OU：身份是 `objectGUID`，显式授权行保留；OU/主机名规则按新事实重新判定（移出范围 → 撤销并断开会话）。改名后 `DialHost()` 跟着变，而 SSH 已知主机是按（项目, 主机名:端口）记的，所以下次连接要重新做一次首次信任（高风险确认）；旧记录用 `ForgetKnownHost` 清理。
- 手工设备被同名目录对象认领（`sync.go` 现有分支）：身份从「操作员录入的一台主机」变成「目录里的对象」，**显式授权作废**，按规则重新判定。
- 已显式授权的手工设备被改了主机名、FQDN 或 IP：授权是针对「那台主机在那个地址」给的，**显式授权作废**并提示重新授权；改备注、标签、收藏不影响。
- 目录里已删除（`dir_state='deleted'`）：判定为未授权并断开会话；显式授权行保留，同一对象从回收站恢复后重新生效。删除后新建的同名计算机是新的 GUID、新的资产，不继承。
- 计算机账户被禁用：不自动改变授权，确认清单里标出。

### 7.4 主机名模式

- 大小写不敏感；尾部的 `.` 去掉；不含 `.` 的模式只比短主机名、含 `.` 的只比 FQDN，两者不混用。
- 通配符不跨标签；非 ASCII 主机名先转成 A-label 再比较，转换失败的不匹配。
- 资产没有 FQDN 时，含 `.` 的模式不匹配它。
- 允许规则只对目录设备生效（T10）；规则未绑定域时对项目内所有已开闸门的域的目录设备生效，确认框里明确写出这一点。

### 7.5 IP

- **冲突**：两台资产记录了同一个 IP（DHCP 复用、手工录入重复）——CIDR 规则对两者一视同仁；按资产的授权不会因为 IP 相同而「传染」。拨号判定时，如果实际 IP 与另一台**被排除规则命中**的资产的台账 IP 相同，拒绝并在原因里指出冲突的设备（宁可误拦）。
- 一台设备多个地址：台账只有一个 `ip`；拨号时逐个地址判定（§2.5）。
- 手工设备的台账 IP 与解析结果不一致：拒绝（§2.5、T15）。
- IPv6、IPv4 映射地址、带 zone 的链路本地地址的处理见 §2.3。

### 7.6 只读模式与写模式到期

- 只读：授权类操作被 `access.read_only` 拒绝；撤销类可用；范围内设备的远程动作是否可用由各动作自己的 `Write` 标记决定，与范围检查无关。
- 域级只读（某个域设为只读）不影响该域设备的远程动作，也不影响撤销（T11）。
- 确认框开着的时候写模式到期：Guard 现有的「确认后复判只读」会拒绝，状态不变。
- 写模式到期**不**撤销已有授权，也不因范围原因断开会话（会话在切回只读时是否回收，按 ARCHITECTURE §3.3 走 `Sessions.RecycleAll`）。授权清单存在库里，重启后仍然有效。
- 「审批人约束」打开时，`asset.authorize` 与其它高风险动作一样返回 `access.approver_required`，要等 P5 的审批流；这是现有行为，不为授权开例外。

### 7.7 MCP（P6 只读）与 `system`

- 范围检查与 Actor 无关，MCP 的 `probe`/`remote-read` 级工具对未授权设备同样被拒并审计。
- MCP 不能授权（高风险无确认框，现有逻辑）；不能撤销由 P6 的拒绝清单保证，#26 不动。
- MCP 的只读工具可以读到授权状态（`asset.read`），返回里不含敏感属性。
- `system` 的定时探测只会碰到范围内的设备；`system` 不能授权。

### 7.8 其它

- OU 改名或移动后，规则里的 DN 不再匹配（默认拒绝方向），设置页显示「没有设备命中」的提示；不跟随 `objectGUID`。
- 规则很多或资产很多时的重算：一次事务内全量比对，规模是「资产数 × 规则数」的内存运算；实现时用台账的现有规模做一次基准，过慢再按域分批。
- 多项目（P5）：两张表都带 `project_id`，判定只取当前项目的规则；P5 的项目隔离在此基础上扩展，不需要再迁移这两张表的主体结构。

## 8. 需要负责人取舍的点

| # | 问题 | 推荐 | 备选与代价 |
| --- | --- | --- | --- |
| T1 | `assets.authorization` 的语义 | **生效状态的物化**，真相在 `host_scopes`，Guard 实时判定；改判定输入的写入只走 `scopeTx`（§2.4） | 备选：保留为「单台显式授权位」，规则另算——列表筛选与台账页的 Authorisation 列就得另想办法，且同一件事有两个真相 |
| T2 | 要不要显式排除（deny） | **要，排除优先于允许** | 备选：只做允许——「整个 OU 除了这几台」只能靠逐台枚举，演练授权里的排除条款表达不了 |
| T3 | IP/CIDR 规则的匹配依据 | **两段**：清单阶段用台账 IP，拨号前用实际 IP 再判（§2.5）。P3 不为未授权设备做 DNS 解析，目录设备「只靠 CIDR 允许」要等有 IP 才生效 | 备选：允许对未授权设备做「仅 DNS 解析」来补 IP（包只发给 DNS，不碰目标）——如果要，建议作为 #25 的显式动作，不放进 #26 |
| T4 | 撤销（收紧）是否也受只读约束、要不要原生确认 | **不受只读约束、不弹原生框、只审计**；页面内确认并列出将断开的会话数。详见表后说明 | 备选：两个方向都按高风险处理——与 #26 评论原话一致、规则简单，但只读模式下无法撤销 |
| T5 | `domain_scopes` 在 P3 是否生效 | **生效，作为域级闸门**：一键撤销整个域、授权的生命周期锚在域实例上（删域即作废），P5 在此基础上扩展目录写入范围 | 备选 A：只建表不使用（留一张空表）。备选 B：推迟到 P5，#26 只做 `host_scopes`，同步改 issue 与 ARCHITECTURE §5.2 |
| T6 | 范围规则对「以后同步进来的设备」是否自动生效 | **自动生效**（这正是按 OU/模式/CIDR 授权的意义），同时：确认框写明、同步结果与审计里报告「本轮因规则新获授权 N 台」 | 备选：规则只是「批量勾选器」，确认时展开成逐台授权，新设备永远要再授权一次——最贴近「新同步设备默认未授权」的字面意思，但 OU/模式规则就名存实亡 |
| T7 | 手工设备的编辑/导入让设备落入允许规则时怎么办 | **该次写入按 `asset.authorize` 处理**（要写模式 + 两级确认）。采用 T10 后只剩「IP 落入 `cidr` 允许规则」这一种情形 | 备选：`cidr` 允许规则也不适用于手工设备，手工设备只能逐台授权——更简单，T7 随之消失，但 CIDR 允许规则在 P3 基本没有用武之地 |
| T8 | 界面归属与设计缺口 | #26 交付设置「项目与范围」小节、规则对话框、授权确认组件；Computers 台账页与详情页的入口归 #30。设置小节与批量条上的授权按钮**没有设计稿**，需要设计补图，或由负责人认可 §5 的草图按 DESIGN.md / DESIGN-SYSTEM 实现 | 备选：#26 只做后端与 IPC，界面全部并入 #30——#26 合并后在 #30 之前没有任何界面入口可以授权 |
| T9 | 授权有效期、授权单号、签署人（设计稿的 Authorisation 卡片里有） | **P3 不做**，只留一个纯文本 `note`；有效期涉及到期自动撤销与断开会话，和 P5 的项目一起做 | 备选：P3 就加 `not_after`——要多做一个到期定时器与对应测试 |
| T10 | 手工设备适用哪些规则 | **`ou`/`hostname` 的允许规则只对目录设备生效**，手工设备只能按 `asset`/`cidr` 获得授权；排除规则对所有设备适用 | 备选：`hostname` 允许规则也适用于手工设备——可以按主机名模式批量授权手工设备，但主机名是操作员自己填的，规则几乎不起约束作用 |
| T11 | 远程动作是否受**域级只读**约束 | **不受**：Guard 不用资产的域去填 `DomainID`，域级只读只管目录写入；远程执行由全局只读与写模式时限约束 | 备选：受约束——「把域设为只读」同时冻结该域设备的远程执行，语义更宽，但要改 ARCHITECTURE §3.1 的定义，手工设备也无从适用 |
| T12 | 拨号地址的来源 | **只取台账**：入参只有资产 ID，主机名由资产记录推导，地址只能来自 `AuthorizeDial`；#100 的 `Target.Host` 与 `ConnectInput.Addr` 删除，实验环境改用「IP 为靶机地址的手工设备」 | 备选：保留实验用的地址覆盖，但覆盖值也必须过 `AuthorizeDial` 且命中一条 `cidr`/`asset` 规则——多一条只为测试存在的路径 |
| T13 | 两套窄接口与拒绝码合一 | **保留 Guard 这一套**（`Remote` 标记 + `access.out_of_scope`），删除 `remote.DeviceAuthorizer`/`DenyAll` 与 `remote.device_not_authorized`；由 PR-A 删（#100 先合并时），或作为 #100 的评审意见（PR-A 先合并时），见 §10.1 | 备选：保留 `DeviceAuthorizer`，由 `asset` 服务实现它——检查发生在 Guard 之外，每个连接器都要记得调用并自己写拒绝审计，`exec`/`shell` 的逐次复核也要各自实现 |
| T14 | 没有登记为资产的临时目标（#100 允许 `AssetID` 为空） | **P3 一律拒绝**：先登记为手工设备并授权 | 备选：允许临时目标，按 `host:port` 单独授权——需要第二套不挂在资产上的授权与审计模型 |
| T15 | 台账 IP 与解析出的 IP 不一致 | **手工设备拒绝**（有台账 IP 时只拨台账 IP；主机名能解析且结果不含它就拒绝）；**目录设备不拒绝，只记审计** | 备选 A：都只记审计——手工设备的主机名一旦被改指向，连接跟着走。备选 B：都拒绝——目录设备的 IP 多半是动态的，台账 IP 一过期就连不上 |
| T16 | 远程会话登记由谁引入、键怎么定 | **PR-A 引入** `internal/service/remote.Sessions`（`session.Manager[remote.Session]` 的薄包装），键为「项目\|资产\|协议\|端口\|凭据」；#27 在其上做状态机与 `remote:status` 事件，#28/#29 经它取会话。理由：「撤销后关闭会话」是 #26 的验收项，目前没有任何 PR 提供登记 | 备选 A：按 #27 的 issue 原文由 #27 引入——#26 要等 #27，或先只用假会话验证回收。备选 B：由 #100 引入——它最先需要，但会扩大 #100 的范围 |

**T4 与 #26 评论原话的差异（需要负责人在 #26 上明确答复）**

- #26 评论的原话：`SetAuthorized` 是独立高风险动作，**必须受只读约束**并走两级原生确认，不得复用 `asset.write` 豁免。原话没有区分方向，字面上 `SetAuthorized(ids, false)` 也在其中。
- 本计划的做法：只有**授权方向**（`SetAuthorized(ids, true)`、新增允许规则、删除排除规则、打开域闸门）按原话执行；**撤销方向**用另一个动作 `asset.deauthorize`，豁免全局只读、不弹原生确认框、照常两段审计。两者都不复用 `asset.write` 的豁免。
- 这是在改需求原文，不是对原文的实现。依据是 ARCHITECTURE §3.1 已有的先例「收紧类变更不需要确认，但同样写审计」（回到只读、恢复 TLS 校验等），以及紧急止损不应被写模式到期或确认框冷却挡住。
- 撤销不是没有代价：它会**打断在跑的命令**（例如执行到一半的修复脚本）。所以页面内确认要列出「将断开 N 个会话」，审计结果记录关闭的会话数。
- 负责人认可后要同步的地方：#26 的评论与验收条目、本文 §9.7、ARCHITECTURE §3.1 的动作表。不认可则采用备选：`asset.deauthorize` 取消只读豁免并改为高风险两级确认，其余设计不变。

## 9. 验收标准与验证方式

对应 #26 的三条验收，加上评审登记的补充项。**不以单测通过代替实测**；标了「联合」的条目需要 #25/#27/#28 的连接器在，#26 先合并的话由后合并的 PR 补上实测并在 PR 里贴输出。

### 9.1 单元测试（`go test ./internal/access/... ./internal/store/... ./internal/service/asset/... ./internal/service/remote/... ./internal/ipc/...`）

- **判定函数**（表驱动）：排除优先；四种规则各自的命中与不命中；域闸门未开；孤儿；目录已删除；手工设备不被 `hostname` 允许规则命中、但被 `hostname` 排除规则命中；主机名大小写、FQDN 与短名、通配符不跨标签、无字面字符的模式被拒；CIDR 的 IPv4/IPv6/映射地址、无 IP 不匹配、`/0` 被拒；DN 子树按 RDN 比较（`OU=A,DC=x` 不匹配 `OU=BA,DC=x`）。
- **Guard**：远程动作缺资产目标或 `TargetType` 不是 `asset` → 拒绝；未授权 → `access.out_of_scope` 且审计里有一条拒绝判定；已授权 → 审计 detail 带命中规则，`TargetHost` 是台账里的名字而不是调用方填的；`mcp:*` 与 `system` 调 `asset.authorize` 被拒；只读下 `asset.authorize` → `access.read_only`、`asset.deauthorize` 放行；域级只读不拦远程动作也不拦撤销；两级确认——假 `Confirmer` 记录到 Stage 1/2 与 2/2，任一级取消则状态不变；确认期间写模式到期 → 不生效；**假 `Confirmer` 在确认回调里撤销授权 → 高风险远程请求被拒（确认后重判范围）**。
- **拨号判定**（给 Guard 注入假解析器）：`AuthorizeDial` 拒绝非 `Remote` 的 Grant；被解析的名字等于 `DialHost()`，且只解析一次；解析失败返回的是 DNS 阶段的错误而不是拒绝；DNS 指进排除网段 → 拒绝；手工设备解析结果不含台账 IP → 拒绝，解析失败 → 只返回台账 IP；目录设备台账 IP 与实际不同 → 放行且 detail 里有两个地址；只靠 `cidr` 允许的设备实际地址出了前缀 → 拒绝；IP 冲突 → 拒绝。
- **存储**：迁移可从上一版本升级；外键级联（删域、删资产）；唯一约束与 `kind='asset'` 行 `domain_id` 必须为空的 CHECK；`UpdateDirectory` 不动 `authorization`/`note`。
- **服务**：#91 N1 的并发用例（§7.1）；**同步在中途返回错误时，已写入的部分仍被重算、撤销回调收到对应资产**；孤儿认领、手工设备被认领后显式授权行被清除；预览后有变更 → 提交直接返回 `asset.scope_stale`；**假 `Confirmer` 在确认回调里触发一次改变受影响集合的写入 → 提交返回 `asset.scope_stale` 且库里没有任何变化**；手工设备改 IP 落入允许网段时走 `asset.authorize`；删域在一个事务里清掉按资产的授权并通知撤销；`scopeTx` 约定测试（§2.4）；物化列与实时判定一致。
- **会话登记**（真实 `session.Manager` + `_test.go` 里的假会话）：撤销后对应资产的会话被关闭、别的资产不受影响，返回的关闭数正确；**拨号进行中撤销 → 建成的连接被关闭、不入池**；**连接建成后、`Acquire` 返回前撤销（在复核前后两个时点各测一次）→ 调用方拿不到可用会话**；有打开的终端时（`Hold` 未释放）不被空闲清扫回收，但撤销仍能强制关闭它。
- **直接 IPC 调用**：不经界面，直接调绑定方法——只读模式下 `AssetService.SetAuthorized(ids, true)` 返回 `access.read_only`；写模式下假确认器拒绝则不生效。远程入口的直接 IPC 用例随各入口落地：在 `internal/ipc` 里维护一张「远程 IPC 方法 → 用未授权资产调用」的表驱动测试，并断言表里的方法集合等于 `RemoteService` 的导出方法集合（反射计算，不写死条数），新增远程方法忘了加用例就会失败；同一张表断言这些方法的入参类型里没有主机名与地址字段。`AssetService.Probe`（#25）同理。
- **结构检查**（`go test ./internal/archtest/...`）：§3.5 的各项检查在现有代码上通过；自检用例里种入的违例——服务包里调用 `dialaddr.Authorized`、新协议包里直接 `net.Dial`、连接器包里自己 `LookupHost`——逐个被抓到。
- **协议层**（`go test ./internal/protocol/netprobe/... ./internal/protocol/sshx/... ./internal/protocol/winrm/...`）：`ConnectAddr` 对零值地址报错且监听器收到 0 个连接、全程不碰解析器；`sshx` 与 `winrm` 在 `Host` 指向别处时仍只拨 `Addr`（WinRM 用本地监听器验证 HTTP 传输拨的是钉住的地址）。
- **连接器**（#100 的 `sshconn`）：未授权资产、非 `Remote` Grant → 注入的 `DialFunc`/`FetchFunc` 调用 0 次；撤销授权后 `ForgetKnownHost` 仍然可用。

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
5. 加一条项目级 `hostname` 允许规则，删除域 → 绑定域的规则与域闸门消失、资产成为未授权的孤儿；重新加入同名域并同步 → 孤儿被认领，仍未授权；打开域闸门的预览里列出因那条项目级规则将获授权的设备。

种子里若没有合适的 OU 与计算机对象，在 `deploy/samba-ad/seed*.sh` 里补，并更新其 README。

### 9.3 SSH 靶场（联合，`deploy/ssh-lab`，随 #100）

靶机登记为手工设备（IP 填靶场地址，端口用靶场端口），不使用任何地址覆盖参数。

1. 不授权 → 连接被 `access.out_of_scope` 拒绝，审计有记录，**靶机上没有任何连接到达**（在测试里用一个只计数 `Accept` 的本地监听器当目标来证明）。
2. 按资产授权 → 连接成功，执行 `id` 有输出。
3. 撤销 → 已建立的会话被关闭（`remote:status` 带原因），再次执行被拒；之后仍能删除该主机的已知主机密钥。
4. 改用 `cidr` 允许规则（覆盖靶机地址）授权 → 可连接；再加一条覆盖该地址的排除规则 → 新连接在拨号前被拒，已有会话被关闭。
5. 给这台手工设备填一个主机名，注入给 Guard 的假解析器把它指到另一个监听器 → 拒绝，另一个监听器收到 0 个连接；断言解析只发生一次、拨的是判定通过的地址。

### 9.4 winhost（联合，CI `windows-latest` 本机 WinRM，依赖 #27）

与 9.3 的 1–3 相同，协议换成 WinRM（对本机）：未授权被拒且没有 WS-Man 请求发出（用只计数的本地监听器当目标来证明）→ 授权后 `hostname` 有输出 → 撤销后 shell 被关闭。CI 的 `winhost` job 目前只跑 `./internal/protocol/...`，需要由 #27 或届时的 PR 把 `./internal/service/...` 加进去。

### 9.5 winlab（本机域实验环境，不进 CI）

域成员机 + Kerberos WinRM 上重复 9.2 的第 2、3 步与 9.4。**没跑就在 PR 里明说**。

### 9.6 界面实测（PR-B）

`bun run dev` 实际操作并贴截图：设置里新增 OU 规则 → 页面内清单 → 两级原生确认框（两张截图，核对摘要一致）→ 规则生效；只读模式下授权按钮禁用且直接调用返回 `access.read_only`；撤销在只读下可用，确认里显示将断开的会话数。前端单测只覆盖有行为的部分（预览过期后的重试、错误码到文案与出路的映射、只读下的禁用态），`bun run --cwd frontend test <相关文件>`。原生确认框在 Windows/macOS 上的实际外观靠 CI 产物或实机截图，不能实测的在 PR 里明说。

### 9.7 与 #26 验收条目的对应

| #26 验收 | 证据 |
| --- | --- |
| 未授权设备的探测/连接/执行全部被 Guard 拒绝并审计（含直接 IPC 调用） | 9.1 的 Guard、拨号判定与直接 IPC 用例（#26 自己）；9.3、9.4 的第 1 步（联合） |
| 授权范围变更写审计 | 9.1、9.2：每次变更后查询审计表断言判定与结果两段 |
| 撤销授权后已建立的会话被关闭 | 9.1 的会话登记用例（#26 自己）；9.3、9.4 的第 3 步（联合） |
| （评论）`SetAuthorized` 受只读约束、两级原生确认 | 9.1、9.6——**只覆盖授权方向**；撤销方向按 T4 处理，待负责人在 #26 上确认后改写这一条 |
| （评论）授权不随域重建继承 | 9.2 第 5 步 |
| （#91 N1）同步期间撤销授权，同步后仍未授权 | 9.1 的并发用例 |

## 10. 拆分与顺序

1. **PR-0：#91 遗留（N1–N3）**。`UpdateDirectory` 与同步写回的改造、并发测试、告警聚合、真实域 SID 断言、复用 `SplitDomainSID`、HANDOFF 表述修正。不依赖任何取舍点，可以立即做。
2. **PR-A：范围后端**。迁移、判定函数、Guard 的范围检查与确认后复判、`DialHost`/`AuthorizeDial`/`StillInScope`/`PartitionInScope`、结构上默认拒绝（§3.5：`internal/dialaddr`、协议层拨号入口、`archtest`）、`service/remote.Sessions` 与 `internal/session` 的两个小接口、`asset` 服务的范围管理/预览/`scopeTx`/撤销通知、删域事务、IPC、`docs/ipc.md` 与 ARCHITECTURE 更新、9.1 与 9.2 的测试，以及 §10.1 的必改项（视合并顺序）。PR-A 如果因为体量要再拆，只能沿别的线拆（例如把 IPC 与规则管理放到后一个 PR）；§10.1 标了「不可拆」的几项必须和 Guard 范围检查留在同一个 PR。
3. **PR-B：界面**。设置「项目与范围」、规则对话框、授权确认组件、错误文案与 i18n、9.6 的截图。

### 10.1 #100（#28）的必改项与由谁落地

| # | 改动 |
| --- | --- |
| 1 | `internal/remote/remote.go`：删除 `Device`、`DeviceAuthorizer`、`DenyAll`（包里只留 `Session`/`Shell` 等会话契约） |
| 2 | `sshconn`：`New` 去掉 `devices` 参数；`Connect` 与 `ReplaceHostKey` 去掉 `devices.Authorized` 与随后的 `Guard.Reject`；删除 `CodeDeviceNotAuthorized`、i18n 两份的 `err.remote.device_not_authorized`、`docs/ipc.md` / ARCHITECTURE §6.3 / HANDOFF 里的对应描述、测试里的假授权器 |
| 3 | `sshconn.Target` 改为 `{ProjectID, AssetID 必填, Port}`；删除 `Host`、`ConnectInput.Addr`、`targetID()` 的 `host:port` 回退 |
| 4 | `remote.ssh_connect/exec/shell` 的请求改为 `TargetType: access.TargetAsset`、`TargetID: 资产 ID`；主机密钥三个动作的请求不变 |
| 5 | `actions.go`：`remote.ssh_connect`、`remote.exec`、`remote.shell` 置 `Remote: true`；主机密钥三个动作不置 |
| 6 | `connect()`：`AuthorizeDial(grant)` → `sshx.Endpoint{Host: grant.DialHost(), Addr: 通过的地址}`；多个地址按序尝试；`sshconn` 里不再有解析 |
| 7 | `Connect` 经 `Sessions.Acquire` 取会话；`guarded.Close` 只放手自己的引用 |
| 8 | 集成测试改为「手工设备 + 按资产授权」，不再用假授权器与 `Addr` 覆盖 |
| 9 | `protocol/sshx`：`Endpoint.Addr` 改为 `dialaddr.Addr` 且必填，删除 `Endpoint.Resolver`，`Dial`/`FetchHostKey` 走 `netprobe.ConnectAddr`（§3.5） |

**不可拆**：第 1、2、5 项（删除 `DenyAll`、`sshconn` 去掉授权器、三个动作置 `Remote: true`）必须与 Guard 的范围检查（§3.2）在**同一个 PR** 里合并。少了范围检查就删 `DenyAll`，SSH 连接对所有设备放行；有了范围检查却漏了第 5 项，`Check` 对这三个动作不做范围判定。第 9 项与 §3.5 的 `archtest` 也放在这个 PR：它们顶替的是 `DenyAll` 原来「没接授权就连不出去」的作用，晚一步合并，中间这段就只剩约定。

- **#100 先合并**（目前看更可能）：上表各项进 PR-A 的必改清单，按上面「不可拆」的要求与 Guard 范围检查一起合并，保证不出现既没有 `DenyAll` 又没有范围检查的中间状态。
- **PR-A 先合并**：以上作为 #100 的评审意见提出，#100 rebase 后直接按对齐后的接口实现，不再引入 `DeviceAuthorizer`；`sshx` 一进主干就受 §3.5 的 `archtest` 约束。
- 在那之前，`DenyAll` 的签名是事实标准，#27 若要在 #26 之前合并，照 #100 的写法用 `DenyAll`，届时一并替换。

### 10.2 与其它并行工作的衔接

- **#25**：注册 `asset.probe` 时置 `Remote: true`；调度器先 `PartitionInScope` 再逐台 `Check`；探测链的 DNS 阶段就是 `AuthorizeDial`（探测代码自己不解析），TCP 与握手阶段经 `netprobe.ConnectAddr` 只探测通过的地址。漏了其中任何一步，探测发不出包（§3.5）。
- **#27**：连接动作置 `Remote: true`，入参只收资产 ID；`winrm.Target{Host: DialHost, Addr: AuthorizeDial 返回的地址}`（`Addr` 的类型由 PR-A 改好，#27 的服务包默认在 `archtest` 的禁止之列）；经 `Sessions` 取会话，状态机与 `remote:status` 事件建在 `Sessions` 之上。
- **#29**：每个 `RemoteService` 方法在 9.1 的表驱动 IPC 测试里有一行；入参只有资产 ID。
- **#30**：台账页的列、视图、批量条与详情卡片接入 PR-A 的 IPC 与 PR-B 的组件。
- **P6（MCP）**：MCP 拒绝清单加入 `asset.deauthorize`；#26 不涉及。
- 迁移编号：谁后合并谁顺延。
