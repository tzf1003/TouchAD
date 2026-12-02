# P3-4 设备授权清单与范围检查：实施计划（#26）

> 状态：**计划，尚未实现**。取舍点 T1–T17 已决定（负责人 2026-12-01，全部按推荐，见 §8）。PR-A 在本计划复审通过后启动，PR-B 跟在 PR-A 之后；PR-0 即 #102，已合并。
> 核对基准：master `25f89db`（已含 #100 SSH 连接器与 #102 资产同步列级更新）；在飞的 #103（#27 WinRM，草稿）head `441185f`，预计先于 PR-A 合并。合并后一律以 master 为准，PR-A 开工时按当时的 master 重新核对 §10.1 的清单。
> 本文件是计划类文档：#26 合并后把结论并入 ARCHITECTURE.md（§3.1、§3.3、§5.2、§6.3、§7.1、§8.3、§13），然后删除本文件（AGENTS.md「文档不堆积」）。

## 0. 结论速览

- **谁来拦**：`access.Guard`，而且只有它。远程类 Action（会向目标设备发包的动作）在 Guard 里做范围检查，不在清单内一律拒绝并审计；UI 的禁用态只是提示，直接调 IPC 也过不去。已合并的 #100 与在飞的 #103 里，Guard 之外的 `remote.DeviceAuthorizer` / `DenyAll` 以及拒绝码 `remote.device_not_authorized`、`remote.device_unauthorized`、`remote.authorizer_failed` 随 #26 删除，全程只有一个拒绝码 `access.out_of_scope`（§3.3、§10.1）。
- **清单是什么**：`host_scopes`（按资产 / OU 子树 / 主机名模式 / IP·CIDR，允许或排除）加 `domain_scopes`（域级闸门）。判定规则：**域闸门未开 → 拒绝；命中任一排除 → 拒绝；命中任一允许 → 授权；否则拒绝**。
- **连到哪里由台账决定**：远程动作只接受资产 ID。拨号主机名从资产记录推导，调用方不能传主机名或地址；解析出的地址要再过一次判定并与资产记录比对，通过的地址才允许拨（§2.5）。「已授权的资产 ID + 任意地址」这条路不存在。台账 IP 由谁维护、何时刷新见 §2.6。
- **`assets.authorization` 列**：改为「生效授权状态」的物化结果，只由范围重算写入；同步、普通编辑、导入都不再写它（顺带根治 #91 N1）。Guard 判定时**实时重算**，不信物化列，所以物化列漏更新只会造成显示滞后，不会放行。
- **放宽与收紧不对称**：授权（放宽）= `asset.authorize`，受只读约束 + 两级原生确认；撤销（收紧）= `asset.deauthorize`，只读模式下也能做、不弹原生确认、照常审计。这与 #26 评论的原话有出入，负责人已按此决定，最终口径见 §8 T4。
- **撤销即断开**：远程会话统一登记在一个池里（`internal/service/remote` 持有的 `session.Manager[remote.Session]`，SSH 与 WinRM 共用，键里带项目、资产与端口）；范围重算给出「由授权变未授权」的资产集合，提交后按资产回收会话。会话**先登记、再复核**，拨号期间被撤销的连接不会入池（§3.4）。
- **结构上默认拒绝**：`internal/protocol/**` 对外的拨号入口——远程一侧（SSH、WinRM、探测）和目录一侧（LDAP、Kerberos 的 KDC）——都只接受 Guard 给出的地址类型（`dialaddr.Addr`，零值无效，非测试代码里只有 `internal/access` 能构造），不再留「给主机名、协议层自己解析」的入口；我们自己代码里的解析（含 KDC 的 SRV 发现）收进 Guard。`archtest` 按「包 × 符号」的允许清单禁止其他包自行解析或拨号。以后的连接器漏标 `Remote` 或绕开 Guard，拿不到地址，结果是拨不出去。这是「编译器 + CI 检查」的保证，不是纯类型系统的保证。有两处由第三方库自己拨号（WinRM 走 HTTP 时的 NTLM/Kerberos 传输、Kerberos 库拨 KDC），`archtest` 看不进库里，约束办法是只喂 IP 字面量、系统代理生效时拒绝连接，并各配单测；Windows 上 LDAP 的 SSPI 绑定由操作系统定位 KDC，不经 Guard。边界与不能保证的情形列在 §3.5。
- **四处竞态已补**：确认框关闭后重判范围；授权提交在确认之后、写库事务里再核对摘要；会话先登记再复核；同步中途失败也重算并通知撤销（§3.2、§4.2、§3.4、§7.1）。
- **拆分**：PR-0（#91 遗留 N1–N3，即 #102，已合并）→ PR-A1（只收紧：地址类型、目录一侧的拨号入口、`archtest`；排在 #103 之后，同一个 PR 里把 `winrm` 对 `kerb` 的调用一起改掉，保证编译）→ PR-A2（迁移、判定、Guard 范围检查、远程一侧的拨号入口、会话统一登记、服务、IPC、对 #100 与 #103 的必改项、资产用户侧写入改按列写、测试；删除 `DenyAll` 的几项不可从 Guard 范围检查里拆出去，见 §10.1）→ PR-B（界面）。
- **远程 Kerberos 的 KDC 来源**（T17，已决定，协调者细化）：realm 与 KDC 只取**本项目里已配置、且域闸门已打开**的域的域配置，范围是「资产所属域」与「凭据 realm 所在域」两者的并集（后者为了支持跨域管理员）；设备记录与调用方都不能指定 KDC。手工设备没有所属域，Phase 3 不支持 Kerberos。

## 1. 现状与约束（已核对代码）

| 事实 | 位置 | 对本计划的含义 |
| --- | --- | --- |
| `assets.authorization` 已存在，`CHECK IN ('unauthorized','authorized')`，默认 `unauthorized` | `internal/store/migrations/sqlite/0004_assets.sql` | 不改列定义（SQLite 改 CHECK 要重建表）；只改写入方 |
| `AssetRepo.Update` 覆盖整行。master 上同步把资产读进内存后整行写回（#91 N1）；#102（已合并）把同步一侧改成列级的 `UpdateDirectory` / `ClaimOrphan`。用户一侧（`Service.Update`、CSV 导入）仍然先读后整行写 | `internal/store/asset.go`、`internal/service/asset/asset.go`、`csv.go`、`sync.go` | 同步一侧已由 #102 修掉。反向竞态还在：用户编辑与同步或撤销交错时，旧的目录列与 `authorization` 会被写回。PR-A 把用户侧也改成按列写，并取消整行 `Update`。另外 `Create` 与 `ClaimOrphan` 的语句里也还写着 `authorization`（`internal/store/sqlite/assets.go`），一并去掉（§2.4、§7.1） |
| 台账 IP 的写入方只有手工建档、编辑（目录设备只允许改 IP）与 CSV 导入；LDAP 同步不取 IP（`syncAttrs` 里没有），目录设备的 IP 没有人刷新 | `internal/service/asset/asset.go`、`csv.go`、`sync.go` | IP/CIDR 规则与「台账 IP 冲突」检查依赖的数据可能陈旧；谁维护、何时刷新见 §2.6 |
| `doSync` 中途有多处 `return res, err` | `internal/service/asset/sync.go` 的 `doSync` | 「一轮结束后重算」必须用 `defer`，否则部分同步不重算 |
| 孤儿资产认领时核对域 SID 并把授权重置为未授权 | `sync.go`（认领分支） | 授权不随域重建继承——范围表沿用同一语义 |
| Guard 步骤：只读 → `Policy.Allow` → 明文 → 高风险确认（`Reconfirm` 非空则两级）→ **确认后只复判只读**→ 审计 | `internal/access/guard.go` `check()` | 范围检查插在只读之后、`Policy` 之前；确认后要再判一次范围 |
| `Policy.Allow(req, spec) (bool, string)` 没有 ctx、不能返回错误，拒绝码固定 `access.policy` | `guard.go` | 范围检查不塞进 `Policy`，单独一步、单独错误码 |
| 域级只读只对 `Write && Target && DomainID != ""` 的请求生效 | `guard.go` `readOnlyDenial` | Guard 给远程请求填不填 `DomainID` 会改变产品语义（T11） |
| `ActionSpec{Write, Target, ExemptGlobalReadOnly, MinRisk, AuditAllowed}`；资产写入三个动作豁免全局只读 | `internal/access/actions.go` | 新增 `Remote` 标记与两个授权动作；授权动作**不**豁免只读 |
| 原生确认框列出动作、发起者、风险项（逐条不截断）、目标数量与前 5 项、摘要前 12 位；没有超时 | `internal/platform/confirm.go` | 批量授权直接复用；确认期间状态可能变化，提交时要再核对 |
| 预览→提交用 `ExpectDigest` 核对「提交的就是预览过的那份」 | `internal/service/asset/csv.go` | 批量授权的预览/提交沿用同一做法 |
| `session.Manager[C io.Closer]`：`Get` 在拨号前就登记条目；`RecycleWhere` 连「正在拨号」的条目一起回收，拨号期间被回收的连接建成后直接关闭、不入池（`epoch` 比对） | `internal/session/session.go` | 远程会话登记直接复用它，不另写登记表；`remote.Session` 有 `Close() error`，满足 `io.Closer` |
| `netprobe.Target.Addr`、`sshx.Endpoint.Addr`、`winrm.Target.Addr` 非空时跳过 DNS 直连 | `internal/protocol/*` | 钉住地址拨号的机制是现成的。但 `Addr` 为空时协议层会**自己解析 `Host` 并拨号**（`netprobe` 的 `resolve`），连接器不经 Guard 也能拨通。目录侧用的包同样对外提供按主机名拨号的入口：`ldapx.NetDialer.Dial` / `FetchCert`（`internal/protocol/ldapx/dial.go:24,308`）、`kerb.Login`（`internal/protocol/kerb/kerb.go:47`，KDC 列表为空时还会做 SRV 发现）——协议层入口要整体收紧（§3.5） |
| 目录侧的每次拨号都紧跟在一次 `Guard.Check` 之后：连接用 `directory.connect`，连接测试与取证书用 `domain.test`；服务器与 KDC 的名字来自域记录或正在测试的表单 | `internal/service/domain/connect.go:101`、`domain.go:710`、`pin.go:309` | 目录侧也能做到「拿着 Grant 向 Guard 要地址」，不需要另开入口（§3.5） |
| SQLite 已开 `foreign_keys(1)`、`_txlock=immediate`，有 `Store.InTx`；删域目前**不在事务里** | `internal/store/sqlite/sqlite.go`、`internal/service/domain/domain.go` 的 `Delete` | 可以用外键级联；删域要改成事务（§7.2） |
| 前端还没有资产台账页（`Computers.tsx` 目前是目录对象页） | `frontend/src/pages` | 台账页入口属于 #30；#26 的界面范围见 §5 |

**#100（#28 SSH 连接器）已合并**（下表按 master `25f89db` 核对），与本计划直接相关的现状：

| #100 留在 master 上的现状 | 位置（master `25f89db`） |
| --- | --- |
| 契约包 `internal/remote` 不依赖业务、权限与存储；含 `Session`/`Shell`，以及 `Device{AssetID 可空, Host, Port}`、`DeviceAuthorizer.Authorized(ctx, projectID, Device) (bool, error)`、默认实现 `DenyAll` | `internal/remote/remote.go:60-77` |
| `sshconn.Connect` 先调 `devices.Authorized`，不通过就 `Guard.Reject(..., "remote.device_not_authorized", …)`，再 `Guard.Check(remote.ssh_connect)` | `internal/service/sshconn/sshconn.go:29,113-131` |
| `Target{ProjectID, AssetID 可空, Host, Port}` 的 `Host` 由调用方给；`ConnectInput.Addr` 可覆盖 DNS；请求的 `TargetType` 是 `"ssh"`，`TargetID` 是资产 ID 或 `host:port` | `sshconn.go:67-72,98-103,118-120,152-157` |
| `Connect` 直接把 `remote.Session` 交给调用方，**没有会话登记**；`guarded.Exec/Shell` 每次只过 `Guard.Check(remote.exec/shell)` | `sshconn.go:113-150`、`session.go:33-61` |
| 已注册动作：`remote.ssh_connect`（低风险，不受只读约束）、`remote.exec` / `remote.shell`（`Write+Target`）、`remote.ssh_hostkey_trust/replace/forget`（高风险）。`forget` 是纯本地操作，不向目标发包 | `internal/access/actions.go` |
| 迁移 `0005_ssh_known_hosts.sql`；已知主机按（项目, `host:port` 字面值）记录 | `internal/store/migrations/sqlite/` |
| `sshconn` 还没有接进组合根与 IPC（随 #29/#30 绑定）；SSH 靶场 `deploy/ssh-lab` | `internal/app`、`deploy/ssh-lab` |

**#103（#27 WinRM，草稿）在飞**，与本计划直接相关的现状（合并后行号以 master 为准）：

| #103 现状 | 位置（#103 `441185f`） |
| --- | --- |
| 新增 `internal/service/remote`：`Service` 自带会话池 `session.Manager[remote.Session]`，键由项目、设备、协议、凭据组成（没有端口）；已有状态事件 `remote:status`、空闲清扫、`RecycleAll`、`Forget(deviceID)`、`Disconnect`、`Sessions()`，并已接进组合根与 IPC | `internal/service/remote/service.go:62-145`、`internal/app/app.go`、`internal/ipc/remote.go` |
| `DenyAll` 的第二个使用方：`Deps.Authorizer remote.DeviceAuthorizer` 缺省为 `remote.DenyAll{}`；`authorize()` 不通过时 `Guard.Reject`，拒绝码 `remote.device_unauthorized`、`remote.authorizer_failed` | `service.go:41-44,64,205-215`、`internal/service/remote/types.go:22,25` |
| 请求的 `TargetType` 是 `"device"`；设备信息由 `Devices` 接口给出，`Device` 自带 `Host`、`Addr`（覆盖 DNS）、`Realm`、`KDCs` | `service.go:206-207,257-258`、`types.go:34-40` |
| 新动作 `remote.connect`、`remote.query`（低风险）；`remote.exec` 在变基后沿用 master 的定义 | `internal/access/actions.go:151,153,213-214` |
| 协议层 `winrm.Target.Addr` 为空时用 `Host` 拨号。HTTPS 走自己的传输（自带 `net.Dialer`，没有设代理）；**HTTP 的 NTLM / Kerberos 传输是第三方库内部建的**（`mwinrm.NewEncryptionWithSettings` → 库里自己的 `net.Dialer` 与 `http.Transport`，`Proxy` 取 `http.ProxyFromEnvironment`），这条路径上库不接受外部传入的拨号函数或代理函数。`Probe` 自己 `LookupHost` 取第一个地址、自己 `net.Dialer` 拨号，随后 `New(t)` 再解析一次，地址没有钉住 | `internal/protocol/winrm/conn.go:61-62,83,101,112-113`、`https.go:37-40`、`probe.go:34-56` |
| Kerberos：`Target.KDCs` 来自设备配置，realm 在设备没填时取凭据的 realm；`Probe` 用它们调 `kerb.Login`，`buildConn` 用它们生成 krb5 配置交给第三方库，库自己去拨这些 KDC——口令派生的预认证数据会发往设备记录指定的主机 | `internal/protocol/winrm/target.go:49-50`、`probe.go:88`、`conn.go:90`、`internal/service/remote/types.go:39-40`、`internal/app/remote.go:28` |
| 长命令期间用定时器保活：`keepAlive` 周期性调用新增的 `session.Manager.Touch` | `service.go:33,458-471`、`internal/session/session.go:273-274` |
| 组合根没有给 `Devices` 与 `Authorizer`，现在什么都拨不出去；IPC 只暴露 `Sessions` / `Disconnect` | `internal/app/app.go`、`internal/ipc/remote.go` |

`internal/remote` 这个契约包同时被两条线改过（#100 定义，#103 新增 `internal/remote/ext.go` 等），PR-A 删 `Device` / `DeviceAuthorizer` / `DenyAll` 时以当时的 master 为准。#25 还没有分支。#102（#91 遗留 N1–N3，即本计划的 PR-0）已合并。对齐办法与由谁落地见 §3.3 与 §10.1。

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
- **资产行不再有整行写入**（#102 评审 N-a）。同步一侧 #102 已改成只写目录来源列（`UpdateDirectory`、`ClaimOrphan`）；用户一侧的 `Service.Update` 与 CSV 导入在 master 上仍是「读出 → 改内存副本 → 整行 `Update`」，读与写之间若有同步或撤销，旧的目录列、`dir_usn`、`field_meta` 和 `authorization` 会被写回——改一次 IP 就可能把刚撤销的授权写成已授权。PR-A 把用户一侧也改成按列写，并从 `AssetRepo` 里删掉整行 `Update`（§7.1）。还有两条语句在写这一列，同样去掉：`Create` 的插入列里不再有 `authorization`（靠列的默认值 `unauthorized`；调用方传什么都不起作用），`ClaimOrphan` 不再把它写成未授权（认领发生在 `scopeTx` 里，认领后清掉 `kind='asset'` 行并重算，结果由判定给出，§7.2）。改完以后：此后 `authorization` 只有范围重算这一个写入方，是存储接口保证的，不靠每个调用方自觉；配一条约定测试，断言 `internal/store/sqlite` 里除了那一个方法，没有任何语句写 `authorization`（§9.1）。
- 物化列显示「范围内」但拨号时因实际地址被拒（§2.5），是预期行为；错误文案要说明是「地址不符」而不是「设备未授权」。

### 2.5 拨号目标只从资产记录来（T12、T15）

范围判定针对的是**资产**；要让它有意义，实际连接的必须就是这台资产。规则如下。

**主机名与地址的来源**

- 远程动作的入参只有资产 ID、端口、凭据。**没有**主机名与地址参数：#100 的 `Target.Host` 与 `ConnectInput.Addr`、#103 的 `Device.Host` / `Addr` / `Realm` / `KDCs` 从服务层入参与设备记录里删除（§10.1）。协议层的 `Endpoint.Addr` / `Target.Addr` 改成必填，类型换成只有 Guard 判定后才给得出的 `dialaddr.Addr`（§3.5）。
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

**Kerberos 的 KDC 也是拨号目标**（T17）。Kerberos 预认证会把口令派生的数据发给 KDC（AS-REQ 里的加密时间戳可以离线破解），KDC 地址如果来自设备配置或调用方入参，就等于把口令材料发给任意主机——#103 现在正是这样（§1）。另一方面，AS-REQ 发往的是**用户所在 realm** 的 KDC，不是资产所在 realm 的：林根域的管理员管理子域的机器时，先向根域的 KDC 取 TGT，再经转介到子域的 KDC 取服务票据。只认资产所属域会把跨域管理员挡掉。规则：

- 远程连接用的 realm 与 KDC **只取本项目里已保存的域配置**，与目录连接用的是同一份（`domains` 记录里已有）；设备记录与入参里没有 KDC，也没有可以直接生效的 realm。
- 可用的域只有两个来源，取并集：**资产所属域**，以及**凭据的 realm 所对应的域**。两者都必须在 `domain_scopes` 里（域闸门已打开）；资产所属域的这项要求是 §2.2 本来就有的，凭据 realm 所在域是这次加的。
- 凭据的 realm 只用来**匹配**：按大小写不敏感的方式在本项目的域记录里找 realm 相同的那一条。找不到、对应的域闸门没开、或者匹配到不止一条——都拒绝（`access.out_of_scope`，原因里写明是凭据的 realm），不猜、不做 DNS 发现。凭据没有 realm 时按资产所属域处理。它引不进任何新的 KDC 名字：最多是在已配置并已授权的域里再选中一个。
- 生成的 krb5 配置里 `[realms]` 只列这一到两个 realm，各自只有 Guard 给出的 KDC 地址（IP 字面量）；`dns_lookup_kdc`、`dns_lookup_realm` 都关掉；资产的服务主体映射到资产所属域的 realm（写在配置里，不靠 DNS）。票据交换中遇到没列出的 realm 就报错。
- **已知限制**：信任路径要经过第三个 realm 的情形（例如两个子域之间经林根域转介，而凭据与资产分别在这两个子域）P3 不支持，报错里指明缺的是哪个 realm；以后要支持，也只能从本项目已配置并已授权的域里补，不放开 DNS 发现。
- KDC 的地址同样由 Guard 解析并给出（§3.3），协议层只收 `dialaddr.Addr`（§3.5）。
- 手工设备没有所属域，P3 不能用 Kerberos，只能用 #27 支持的其他认证方式——即使凭据的 realm 对得上某个已配置的域也不行（服务主体属于哪个 realm 无从判断，只能靠猜或 DNS）。

由此得到的行为：

- 拿着已授权资产的 ID 连不到别的机器：名字出自台账，地址出自对这个名字的解析并经过比对。
- 已建立的会话绑定在已核对过的 IP 上，不受之后的 DNS 变化影响；每次新建连接都重新解析、重新判定。
- 连接路径**不写台账**：解析结果与台账 IP 不同，不会由 Guard 或连接器改台账，也不会自动改授权状态。台账 IP 由谁写、何时刷新见 §2.6。
- **已知限制**：LDAP 同步拿不到 IP，目录设备在 #25 落地前多数没有台账 IP，对它们「只用 CIDR 允许」在清单阶段不会生效，界面给出原因「没有已知 IP，CIDR 规则无法判定」。目录设备用 OU/主机名规则授权；CIDR 在 P3 主要用于手工设备和排除网段（§2.6、T3）。

### 2.6 台账 IP 由谁维护、何时刷新（#102 评审 N-b）

台账 IP（`assets.ip`，单值）有两个用途：清单阶段的 `cidr` 判定与 IP 冲突检查（§2.2、§7.5）；手工设备的拨号地址（§2.5）。它**不是**目录设备的拨号地址——目录设备拨的是对目录主机名的实时解析结果，所以「拨号目标只从台账来」准确地说是：**名字**只从台账来，地址是对这个名字的解析（手工设备登记了 IP 时就是台账 IP）。

| 写入方 | 何时 | 哪些设备 | `field_meta.ip` 的来源 | 对授权的影响 |
| --- | --- | --- | --- | --- |
| 手工新建、编辑、CSV 导入 | 操作者提交时 | 手工设备；目录设备只能改 IP 这一项 | `manual` + 时间 | 在 `scopeTx` 里重算。手工设备改 IP → 显式授权作废（§7.3）；因此新落进允许规则 → 属于放宽，按 `asset.authorize` 处理（T7）；落出或落进排除规则 → 撤销并断开会话 |
| 在线探测回填（#25） | 每次探测连通之后（定时与手动同一路径） | **已授权的目录设备**（探测只对清单内设备做） | `probe` + 时间（`store.FieldSourceProbe` 已预留） | 在 `scopeTx` 里重算。写入的是这次 `AuthorizeDial` 放行并实际连通的地址，它已经按 §2.2 判过一遍，所以回填不会新增授权，一般也不改变授权状态 |
| 同步时解析 | **不做**（T3 已决定） | —— | —— | 见下 |

约定与理由：

- **手工设备的 IP 只由操作者写**，探测不回填。对登记了 IP 的手工设备，授权的对象实际上就是「这个地址」；自动改它等于自动改授权对象。地址被别的机器占用时靠协议层的身份校验发现（SSH 已知主机密钥、WinRM 的证书固定或 TLS 主机名），这是已知限制。
- **目录设备的 IP 是一次观测**，新观测覆盖旧值（包括操作者早先手填的），来源与时间随 `field_meta.ip` 一起写。未授权的目录设备不被探测，IP 不会自动刷新：只靠 `cidr` 允许是拉不进目录设备的，要用 OU、主机名或按资产授权——这是有意的，否则 DNS 就成了能授予授权的输入。
- **判定不设过期时间**。台账 IP 陈旧只会造成显示不准或多拒，不会造成错放，因为拨号前用实际地址重判（§2.5 第 2 步）：
  - 台账 IP 还在允许网段、实际已经搬走 → 列表显示范围内，拨号被拒，提示地址不符；下一次探测回填后列表改正。
  - 实际搬进了排除网段、台账 IP 还是旧的 → 同上，拨号被拒。
  - 台账 IP 落在排除网段、实际已经搬出 → 一直显示未授权，且因为未授权不会被探测。出路是操作者改台账 IP 或调整规则；界面在原因里写明「按台账 IP 判定」和它的来源、时间。
  - 不按时间把 IP 判成「未知」：那会让授权状态随时钟翻转，既没有操作者动作也没有审计，还会断开正在用的会话。
- **连接路径不写台账**（§2.5）。Guard 对 `assets` 只读，写入方只有上表几个，都经过 `scopeTx`。
- 与 T3、T15 的关系：两点都已按推荐决定，这一节不改变它们。T3 没有采用的备选（同步时或单独对未授权设备做 DNS 解析）若日后重提，上表会多出第三个写入方，那时 `cidr` 允许规则会按 DNS 结果自动授权设备，要按 T6 的办法在同步结果与审计里报告。T15（台账 IP 与解析结果不一致：手工设备拒绝、目录设备只记审计）在有了探测回填之后，目录设备的不一致会在下一次探测时自行消除；手工设备不会，也不应该。

分工：PR-A 提供按列写 IP 的存储方法与经过 `scopeTx` 的服务入口（来源与时间合并进 `field_meta.ip`）；#25 在探测连通后调用它；PR-B 在计算机详情与授权原因里显示 IP 的来源与时间。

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
- #103 的 `remote.connect`、`remote.query` 同样置 `Remote: true`；`asset.probe` 由 #25 注册时带上。谁来改按合并顺序定（§10.1）。
- **漏标 `Remote` 的后果必须是拨不出去，而不是放行。** 光靠 `AuthorizeDial` 只接受 `Remote` 动作的 Grant 做不到这一点：按 master 现在的协议层（#103 的 `winrm` 也一样），`Addr` 为空时 `sshx`/`netprobe`/`winrm` 会自己解析 `Host` 并拨号，一个漏标 `Remote`、主机名取自入参、又不调 `AuthorizeDial` 的连接器照样连得出去，而 `DenyAll` 删掉之后没有别的东西拦它。所以 PR-A 同时收紧协议层入口并加 `archtest`（§3.5）；收紧之后，漏标的动作拿不到可拨的地址。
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

### 3.3 给 #25 / #27 / #28 / #29 的接口，以及与 #100、#103 的对齐

**只保留 Guard 这一套**（T13）。不新增接口类型：`sshconn` 与 #103 的 `service/remote` 本来就直接持有 `*access.Guard`，「窄接口」就是 Guard 上的这几个方法；`internal/remote` 保持只放会话契约，不放授权相关的东西。

```go
// internal/access
func (g *Guard) Check(ctx context.Context, req Request) (*Grant, error)
    // Remote 动作：req.TargetType = TargetAsset，req.TargetID = 资产 ID。
    // 不在清单内 → *DeniedError{Code: "access.out_of_scope"}，已写审计。读规则或资产出错同样按拒绝处理。
func (gr *Grant) DialHost() string
    // 从资产记录推导的拨号主机名（§2.5）。非 Remote 动作的 Grant 返回空。

// 以下三个是全仓库仅有的「名字 → 可拨地址」入口（§3.5）。都不写审计，拒绝经 Grant.Finish 记录。
type DialTarget struct {
    Name  string          // 只当名字用：TLS 主机名校验、SPN、已知主机记录的键
    Port  int
    Addrs []dialaddr.Addr
}
func (g *Guard) AuthorizeDial(ctx context.Context, gr *Grant) ([]dialaddr.Addr, error)
    // 只接受 Remote 动作的 Grant：解析 DialHost() 并按 §2.5 判定，返回允许拨的设备地址。
type KDCRealm struct {
    Realm string       // 取自域记录，不取自凭据或设备
    KDCs  []DialTarget // 域配置里的 KDC；没配就按 SRV 发现
}

func (g *Guard) AuthorizeKDC(ctx context.Context, gr *Grant, credentialRealm string) ([]KDCRealm, error)
    // 只接受 Remote 动作的 Grant。返回资产所属域（排第一），以及 credentialRealm 对应的域（与前者不同时）。
    // credentialRealm 只用于在本项目已保存、域闸门已开的域里匹配，空值按资产所属域处理（T17、§2.5）。
    // 资产没有所属域、凭据的 realm 匹配不到或匹配到多条、对应的域闸门没开 → 拒绝。
func (g *Guard) AuthorizeDomainDial(ctx context.Context, gr *Grant) (servers, kdcs []DialTarget, err error)
    // 只接受会拨号的目录动作的 Grant（现状是 directory.connect、domain.test）：域控与 KDC。
    // 名字在 Check 时就定下来——已保存的域取 domains 记录；尚未保存的域（新建前的连接测试）取
    // Request 里申报的服务器与 KDC，随判定段写进审计。Check 之后换不了名字。

func (g *Guard) SetResolver(r Resolver)
    // Resolver：LookupHost 与 LookupSRV（*net.Resolver 满足；接口从 netprobe 挪到这里）。默认用系统解析器，测试注入假解析器。
func (g *Guard) StillInScope(ctx context.Context, projectID, assetID string) error
    // 不写审计的复核（类比现有的 StillWritable）：会话登记后、清扫时用。
func (g *Guard) PartitionInScope(ctx context.Context, projectID string, assetIDs []string) (in, out []string, err error)
    // 不写审计的批量划分：探测调度、批量操作条「将跳过 N 台不在范围内的设备」用。
```

`AuthorizeDomainDial` 不改变「谁可以连域」：域的服务器与 KDC 仍是操作者在域配置里填的，动作仍是现有的那几个，判定规则不变。变的只是协议层不再接受名字，地址必须出自一次 Guard 判定（§3.5）。

与 master（#100）现状的差异及处理：

| master 现状 | 对齐后 |
| --- | --- |
| `remote.Device`、`remote.DeviceAuthorizer`、`remote.DenyAll`；`sshconn.New(…, devices)` | **删除**。默认拒绝改由 Guard 保证：`Remote` 动作在规则为空时一律 `access.out_of_scope` |
| 拒绝码 `remote.device_not_authorized`（经 `Guard.Reject`） | **删除**，统一为 `access.out_of_scope`；连同文案、文档与测试替身一起删（清单见 §10.1） |
| `TargetType: "ssh"`，`TargetID` 是资产 ID 或 `host:port` | `remote.ssh_connect/exec/shell` 一律 `TargetType: "asset"`、`TargetID: 资产 ID`。主机密钥的三个动作指向的是已知主机记录，保持 `"ssh"` + 记录 ID |
| `Target{ProjectID, AssetID 可空, Host, Port}`、`ConnectInput.Addr` | `Target{ProjectID, AssetID 必填, Port}`；`Host` 与 `Addr` 删除（`ReplaceHostKey` 的入参同样处理）；`targetID()` 里回退到 `host:port` 的分支删除 |
| `sshx.Endpoint{Host: t.Host, Addr: in.Addr}` | `Host: grant.DialHost()`（只当名字用，协议层不解析它），`Addr:` 是 `AuthorizeDial` 返回的 `dialaddr.Addr`；`Endpoint.Resolver` 删除 |
| `Connect` 直接返回会话，没有登记 | 经统一的会话池取得（§3.4） |
| 目录侧：`ldapx.NetDialer`、`kerb.Login` 按名字拨号并自己解析 | 地址由 `AuthorizeDomainDial` 给出（§3.5） |

与 #103（#27，草稿）现状的差异及处理：

| #103 现状 | 对齐后 |
| --- | --- |
| `Deps.Authorizer remote.DeviceAuthorizer`（默认 `remote.DenyAll{}`）、`Service.authorize()` | **删除**，同上 |
| 拒绝码 `remote.device_unauthorized`、`remote.authorizer_failed` | **删除**，统一为 `access.out_of_scope`。「授权器出错」这一种并入 Guard：读清单失败按拒绝处理，不需要单独的码 |
| `TargetType: "device"` + 设备 ID | `"asset"` + 资产 ID（设备 ID 就是资产 ID） |
| `Device` 带 `Host`、`Addr`、`Realm`、`KDCs`，组合根（`internal/app/remote.go`）拿它们组 `winrm.Target`；`Device.Realm` 为空时取凭据的 realm | 这四项从 `Device` 删除。`Host` ← `grant.DialHost()`，`Addr` ← `AuthorizeDial`，realm 与 KDC ← `AuthorizeKDC` 的返回值。**realm 有两个来源，都要收口**：设备上的 `Realm` 删除；凭据的 realm 不再直接填进 `winrm.Target`，只作为 `AuthorizeKDC` 的匹配入参 |
| `Devices` 接口（按设备 ID 取设备）没有实现，组合根没有注入 | 由 `asset` 服务提供适配器：身份部分（资产 ID、项目、所属域）一律读台账；连接配置（协议、端口、是否 HTTPS、认证方式、CA、是否跳过校验）不在 `assets` 表里，存储由 #27 提供，适配器把两者拼成 `Device`。约束：这份连接配置**不得含主机名、地址、realm、KDC**（§10.2） |
| `winrm` 协议层：`Addr` 为空时自己拨 `Host`；`Probe` 自己解析并拨号；KDC 是名字 | 协议层收紧；HTTP 模式交给库的地址是 IP 字面量，系统代理生效时拒绝（§3.5） |
| 自己的会话池，键 `项目\|设备\|协议\|凭据`；`Forget(deviceID)` | 就用它做统一登记，补端口段、按资产回收与范围复核（§3.4） |
| 命令执行期间 `keepAlive` 定时调 `session.Manager.Touch` | 改用 `Hold`（§3.4），`Touch` / `keepAlive` / `touchEvery` 删除 |
| `remote.connect`、`remote.query` 没有 `Remote` 标记 | 置 `Remote: true`（§3.1） |

**切换时不能出现空窗**。#26 合并前 `DenyAll` 保持原样——master 的 `sshconn` 与 #103 的 `service/remote` 都默认用它，眼下它是唯一的拦截。两条不变式：

- 删除 `DenyAll` 的 PR 必须同时启用 Guard 的范围检查，并给全部远程动作置上 `Remote: true`；
- 到那个 PR 合并时，§3.5 的协议层收紧必须已经在 master 上，或者就在同一个 PR 里。

只做收紧的改动可以先合：它只会减少能拨出去的地方，不会放开任何东西。谁来落地见 §10.1。

约定：

- 每台设备一次 `Check`：批量远程动作逐台判定、逐台审计。定时探测的放行记录量由 #25 用 `AuditAllowed: false` 控制（拒绝仍然必记）；调度器先用 `PartitionInScope` 筛掉未授权设备，不要让定时任务每轮对未授权设备刷一遍拒绝审计。
- 会话复用不免检：命中已登记的会话时，本次 `Exec`/`Shell`/查询仍先过 `Check`——这些动作带 `Remote: true` 之后，每次调用都会重新判定设备授权。

### 3.4 会话登记与撤销后关闭会话

master（#100）没有会话登记，`sshconn.Connect` 直接把会话交给调用方。#103 在 `internal/service/remote` 里已经有一份：`Service` 包着 `session.Manager[remote.Session]`，带状态事件、空闲清扫、`RecycleAll` 接线和 IPC 的会话列表与断开。

**计划不另写登记表，就用 #103 的这个池做统一登记，SSH 会话也进同一个池**（T16）。理由：

- 包路径本来就是同一个（ARCHITECTURE §4 给远程会话留的位置），原计划的 `Sessions` 与它重名、重功能；
- 两份登记意味着撤销要回收两处、「将断开 N 个会话」要数两处、清扫与锁屏回收各写两遍，漏掉一处就是撤销后会话还活着；
- #103 的那份已经接好事件与 IPC，缺的只是按资产回收、范围复核和键里的端口。

PR-A 对这个池的改动：

```go
// internal/service/remote（#103 的 Service。若 PR-A 先合并，由 PR-A 建最小的一份，#103 在它上面加 WinRM）
// 键："项目|资产|协议|端口|凭据"，与 directory 的 "域|ldap" 同一写法；各段是生成的 ID，不含 '|'。
//     #103 现在没有端口段；同一台设备不同端口是两条会话。

// lease()：pool.Get（拨号前就登记）→ 登记完成后 guard.StillInScope 复核 → 不通过则 pool.Recycle(key) 并返回 access.out_of_scope。
func (s *Service) RevokeAssets(projectID string, assetIDs []string, reason string) (closed int)
    // 取代 Forget(deviceID)：pool.RecycleWhere(键里的资产 ∈ assetIDs, reason)，返回关闭的会话数。
func (s *Service) CountByAssets(projectID string, assetIDs []string) int   // 撤销预览「将断开 N 个会话」
// Run()：空闲清扫之外，加一轮 StillInScope 清扫。RecycleAll（锁屏、切回只读，ARCHITECTURE §3.3）沿用。
```

SSH 一侧：`sshconn.Connect` 改为经这个池取得会话。`sshconn` 只提供 SSH 的拨号闭包（已知主机校验、取凭据都在闭包里），登记、复核、回收归池。池里存的是协议层会话（`remote.Session`），`sshconn` 的 `guarded` 包装按调用方各包一层；`guarded.Close` 只放手自己的占用，不关共享连接。两边现在各有一套「每次调用先 `Check`」，合到一个池以后每次调用只判一次，不叠两层。

撤销通知由 `asset` 服务发出，组合根接线，写法照 `a.Domain.OnChange(a.Directory.Forget)`：

```go
// internal/service/asset
func (s *Service) OnScopeRevoked(fn func(projectID string, assetIDs []string, reason string) (closed int))
// internal/app：a.Assets.OnScopeRevoked(a.Remote.RevokeAssets)
```

下面几道机制，以及它们各自堵住的窗口：

1. **主动回收**：`scopeTx` 提交后，把「由授权变未授权」的资产交给回调；`RecycleWhere` 关闭这些资产的会话，终端与在跑的命令随连接关闭而结束，`remote:status` 事件带原因。关闭的会话数写进这次变更的审计结果。
2. **先登记、再复核**：
   - 拨号期间被撤销：`Manager.Get` 在拨号前已登记条目，`RecycleWhere` 会连它一起回收，建成的连接按 `epoch` 不一致被直接关闭；重试拨号时拨号闭包里的 `AuthorizeDial` 会拒绝。
   - 连接建成之后、交给调用方之前被撤销：此时条目已在池里。撤销发生在复核之前 → 复核拒绝并回收；发生在复核之后 → 条目已登记，主动回收能找到它。两种顺序都不会漏。
   - 所以顺序固定为「登记 → `StillInScope` → 交出」，不能反过来。
3. **清扫兜底**：池定时列出存活会话的键，逐个调 `StillInScope`，不通过的回收。

**占用：给 `internal/session` 加两个通用的小接口。** 有打开的终端或在跑的命令时不算空闲，不能被空闲清扫回收。master 的 `Manager` 没有「占用」这个概念——`Sweep` 只看 `lastUsed`，也没有列出键的方法。新增的两个接口不带业务含义，LDAP 连接池不调用它们，行为不变：

- `Hold(key string, gen uint64) (release func(), ok bool)`：对**某一代**连接的占用计数，写法与现有的 `Invalidate(key, gen, cause)` 一致。
  - `gen` 不是这个键当前的那一代（已被回收，或回收后同一个键又重建了）→ `ok = false`，调用方按会话已关闭处理。
  - `release` 只作用于它占用的那一代：对已回收的条目是空操作，**不会**减到重建后的新连接头上；`release` 时刷新 `lastUsed`。
  - `Sweep` 跳过占用数大于 0 的条目。`Recycle` / `RecycleWhere` / `RecycleAll` 不看占用——撤销、锁屏、切回只读必须能强制关闭。
- `KeysWhere(match) []string`：列出存活条目（含拨号中的）的键，供 `CountByAssets` 与清扫兜底使用。

`Hold` 与 #103 的 `Touch` 二选一，**选 `Hold`**。#103 的做法是命令执行期间由 `keepAlive` 每隔 `touchEvery` 调一次 `Manager.Touch` 刷新 `lastUsed`。它要多一个定时器和一条必须对齐的退出路径；交互终端（#29）开着但没有调用在跑的时候，还得另外为它起一个定时刷新；而且「在用」只是靠刷新时间间接表达。`Hold` 直接表达占用，结束的时刻由 `release` 确定，也没有定时器。两者不并存：后合并的一方删掉 `Touch`、`keepAlive` 与 `touchEvery`（§10.1）。

不在池外另记一份「键 → 引用数」的表：那是第二份登记，要和 `Manager` 的回收、拨号失败、代际更替逐条路径对齐，容易漂。

**池只在调用方的 `Get` 里同步拨号，从不在后台自己重拨。** 拨号闭包运行在发起调用的那条调用栈上（`session.Manager.Get` 的现有行为），闭包里捕获的 Grant 与 `dialaddr.Addr` 活不过这次调用；连接断了，池不重连，下一次 `Get` 重新走 `Check` → `AuthorizeDial`。这条是不变量，要写进池的注释并配单测（假会话断开后，没有新的 `Get` 就没有新的拨号）：§3.5 的存放位置检查看不到闭包捕获，靠的就是它。协议层会话对象内部按钉住的地址重发请求（WinRM 每个请求一条 HTTP 连接）不算重拨，地址没有变。

同一个键并发 `Get` 时，后到的调用等前一个的拨号结果并复用那条连接：它自己过了 `Check`（范围判定做过），但没有自己的 `AuthorizeDial`，用的是前一个调用核对过的地址——与复用池里已有的连接是同一回事。为了事后能对上，复用时在审计 detail 里记下复用的是第几代连接（`session.Manager` 的 generation）。

不登记的连接：`ReplaceHostKey` 取主机密钥的握手、连接测试（`Probe`）是一次性的，用完即关，不进池；它们同样要过 `Check` 与 `AuthorizeDial`。

**SSH 主机密钥变更后回收已有会话。** SSH 会话进池以后，`remote.ssh_hostkey_replace` / `remote.ssh_hostkey_forget` 成功时，池里还留着按旧密钥建立的连接。做法：这两个动作成功后，`sshconn` 调池的回收接口，关掉该资产的 SSH 会话：用池的 `RecycleWhere` 按「资产 + SSH 协议」选键回收（`RevokeAssets` 用的是同一个调用，只是不带协议条件），同一资产的 WinRM 会话不受影响，状态事件的原因写「主机密钥已变更」。不选「把已知主机记录的版本并进配置指纹 `fp`」：指纹只在下一次 `Get` 时比对，已经借出去的会话（开着的终端）会继续用旧密钥下建立的连接。首次信任（`remote.ssh_hostkey_trust`）之前不存在已建立的会话，不需要回收。

在飞的操作会被打断（验收要求「已建立的会话被关闭」），这与写模式到期「不打断已放行的动作」不同；被打断的动作在 `Grant.Finish` 里记失败与原因。

### 3.5 结构上默认拒绝：没有 Guard 给的地址就拨不出去

`DenyAll` 删掉以后，「默认拒绝」不能只靠后来的每个连接器都记得标 `Remote: true`、都记得用 `DialHost()`。PR-A 把它做进结构里。

这里的「默认拒绝」指的是：**一个新写的连接器什么都不做的时候，拨不出去。** 它由编译器（协议层入口只收一种地址类型）加 CI 检查（`archtest`）共同保证，不是纯类型系统的保证；保证不了的情形列在本节末尾。

范围是 `internal/protocol/**` 的**全部**对外拨号入口，远程一侧和目录一侧都算。只收紧远程一侧不够：`ldapx.NetDialer` 与 `kerb.Login` 这两个按名字拨号的入口还在，任何调得到它们的代码都能把设备给的主机名、KDC 名字递进去——#103 现在的组合根就是这样把设备记录里的 `KDCs` 一路交给 `winrm.Probe` → `kerb.Login` 的。按「哪些包可以调用」开名单也堵不住，因为递名字的正是名单里的包。所以改的是入口的参数类型。

**1. 地址类型**

```go
// internal/dialaddr（新，叶子包，只依赖标准库；access 与 protocol/* 都导入它，protocol/* 仍然不依赖 access）
type Addr struct{ /* 字段不导出；零值无效 */ }
func (a Addr) IP() netip.Addr
func (a Addr) Valid() bool
func (a Addr) String() string
func Authorized(ip netip.Addr) Addr // 唯一的构造入口
```

- 包外写不出非零的 `Addr` 字面量。Go 没有办法让编译器限定「只有某个包能调用 `Authorized`」，这一条交给 `archtest`（第 4 块）。
- **不能反序列化**：不实现 `UnmarshalText` / `UnmarshalJSON` / `Scan`，没有 `Parse*`。地址不能从 IPC 入参、配置文件或数据库里读出来。`archtest` 核对这个包的导出符号就是上面这几个，多出来就失败。
- **地址不绑定设备，也不过期**——它保证的范围要说清楚。一个 `Addr` 只说明「Guard 在某一次判定里放行过这个 IP」，类型上不记是哪台资产、哪一次 Grant。没有做绑定：协议层不能依赖 `access`（ARCHITECTURE §3），绑定只能是一个协议层看不懂的标记，校验不了。没有做过期：WinRM 走 HTTP，会话存续期间每个请求都可能重新拨这个钉住的地址，过期时间会把正常会话打断。代替办法是**限制它能待在哪里**：
  - 只能在一次「`Check` → `Authorize*` → 拨号」的调用栈上，或者在已登记进池的协议层会话对象里（撤销时池会关掉它）；
  - `internal/service/**`、`internal/app`、`internal/ipc` 的结构体字段与包级变量里不得出现这个类型（含嵌套在别的类型里），由 `archtest` 检查；
  - 协议层会话在 `Close` 之后不得再拨号，各协议的单测覆盖。

**2. 协议层的拨号入口只收这个类型**

| 位置 | 改动 |
| --- | --- |
| `protocol/netprobe` | 按名字的 `Connect(ctx, resolver, Target)` 与 `Resolver` 接口**删除**，只留 `ConnectAddr(ctx, addr dialaddr.Addr, port, timeout, report)`：不解析，零值直接报错、不发包 |
| `protocol/sshx` | `Endpoint.Addr` 改为 `dialaddr.Addr`、必填；删除 `Endpoint.Resolver`；`Dial` / `FetchHostKey` 走 `ConnectAddr`。`Host` 只当名字用（已知主机记录的键） |
| `protocol/winrm`（#103） | `Target.Addr` 改为 `dialaddr.Addr`、必填，删掉「`Addr` 为空就拨 `Host`」的分支。**HTTPS**：传输是我们自己建的，`DialContext` 不看 `net/http` 传进来的地址，固定经 `ConnectAddr` 拨钉住的那个，自带的 `net.Dialer` 删除，`Proxy` 明确为空。**HTTP（NTLM / Kerberos 消息加密）**：传输由第三方库在内部建，换不掉拨号器（见下面第 5 块）——交给库的主机一律是 `addr.String()` 这个 IP 字面量（`mwinrm.NewEndpoint` 的主机与请求 URL），库只可能拨到它；连接前检查系统代理，命中就拒绝。`Probe` 不再自己 `LookupHost` 和拨号，各阶段用同一个钉住的地址，DNS 阶段的诊断由服务层从 `AuthorizeDial` 的结果转报；`Target.KDCs` 改为 Guard 给出的地址（见下一行）。`Host` 只用于 TLS 主机名校验与 SPN，不再出现在任何交给拨号方的位置 |
| `protocol/kerb` | `Config.KDCs` 从名字改为「realm → 一组 `dialaddr.Addr` + 端口」、必填（目录一侧一个 realm；远程一侧按 T17 最多两个）；`Config.Resolver` 与按 SRV 发现 KDC 的逻辑删除（发现挪到 Guard）。生成的 krb5 配置只写 IP 字面量，`dns_lookup_kdc = false`（已有）并补上 `dns_lookup_realm = false`：库自己拨号，但只拨得到这几个地址（第 5 块）。`winrm` 里另有一份生成 krb5 配置的代码（`writeKrb5Conf`），并到 `kerb` 的这一份，不留两套 |
| `protocol/ldapx` | `Endpoint.Addr` 改为 `dialaddr.Addr`、必填；`NetDialer.Resolver` 删除；`Dial` / `FetchCert` 走 `ConnectAddr`，传给 `kerb.Login` 的 KDC 同上。多台候选之间的顺序与重试留在调用方（`domain` 服务） |
| #25 的探测 | TCP 与握手阶段走 `ConnectAddr`；DNS 阶段就是 `AuthorizeDial` |

**3. 解析收进 Guard**：`internal/access` 是我们自己的代码里唯一做名字解析（含 SRV 发现）、唯一调用 `dialaddr.Authorized` 的地方；它只解析，不拨号。入口就是 §3.3 的三个：设备地址（`AuthorizeDial`）、远程 Kerberos 的 KDC（`AuthorizeKDC`，资产所属域与凭据 realm 所在域）、域控与 KDC（`AuthorizeDomainDial`）。每个都要一张对应动作的 Grant，名字出自台账或域配置，不出自调用方在 `Check` 之后给的参数。连接器既不解析，也造不出地址。

**4. `archtest`**（按现有 `policy_test.go` 的做法，在 `TestPolicyCheckersCatchViolations` 里种入违例做自检）

- **按类型信息判定，不按源码文本**：用标准库的 `go/types` 把标识符解析到对象再比对（不新增依赖）。文本匹配拦不住别名导入、`var d = net.Dialer{}` 这样的零值构造、方法值和类型别名。
- **构造入口**：非测试文件里，`dialaddr.Authorized` 只能出现在 `internal/access`。测试文件可以调用（协议层的 `integration` / `winhost` 测试要自己造地址）。
- **不得自行解析或拨号**。禁止的符号：
  - `net`：`Dial*`、`Dialer`、`Lookup*`、`Resolver`、`DefaultResolver`、`ResolveTCPAddr` / `ResolveUDPAddr` / `ResolveIPAddr`、`ListenPacket`；
  - `crypto/tls`：`Dial`、`DialWithDialer`、`Dialer`；
  - `net/http`：构造 `http.Transport` 或 `http.Client`（零值的 `Transport` 会用默认拨号器），`DefaultClient`、`DefaultTransport`，`http.Get` / `Post` / `Head` / `PostForm`；
  - `golang.org/x/crypto/ssh`：`ssh.Dial`，以及 `*ssh.Client` 的 `Dial`、`DialTCP`、`DialContext`、`Listen`、`ListenTCP`、`ListenUnix`（端口转发：从已授权的机器再跳到别处；master 上没有调用方）；
  - `github.com/go-ldap/ldap/v3`：`Dial*`、`DialURL`；它的 `gssapi` 子包：`NewClientWithPassword`、`NewClientWithKeytab`、`NewClientFromCCache`、`NewSSPIClient*`；
  - `github.com/jcmturner/gokrb5/v8`：`client.NewWithPassword`、`NewWithKeytab`、`NewFromCCache`，`spnego.NewClient`（传空值会用默认 HTTP 客户端）、`spnego.SetSPNEGOHeader`；
  - `github.com/masterzen/winrm`（#103 引入）：这个包**只允许 `protocol/winrm` 导入**；包里凡是返回客户端或传输的导出构造函数——`NewClient`、`NewClientWithParameters`、`NewEncryption`、`NewEncryptionWithSettings`、`NewClientKerberos`、`NewClientNTLMWithDial`、`NewClientNTLMWithProxyFunc`、`NewClientWithDial`、`NewClientWithProxyFunc`——以及直接写 `ClientNTLM`、`ClientKerberos` 的字面量，默认全部禁止；
  - `net/http` 再加一项：`ProxyFromEnvironment`；`golang.org/x/net/proxy` 整包；
  - 整包禁止导入（标准库里自带拨号的其他包）：`net/smtp`、`net/rpc`、`net/rpc/jsonrpc`、`log/syslog`。

  对上面列出的三个第三方库（`masterzen/winrm`、`gokrb5` 的 `client` 与 `spnego`、go-ldap 的 `gssapi`），规则是**默认禁止、按符号放行**：检查按「导出函数名以 `New` 开头且不在名单里」判，库升级后新增的构造入口自动落在禁止一侧，不靠人去补清单。

  允许的例外是一张「包 × 符号」的显式名单，逐项写明理由；名单之外一律禁止，**新加的连接器包默认就在禁止之列**，往名单里加一行是评审看得见的改动：

  | 包 | 允许的符号 | 理由 |
  | --- | --- | --- |
  | `protocol/netprobe` | `net.Dialer` | `ConnectAddr` 里拨钉住的地址，全仓库唯一的 TCP 拨号点 |
  | `protocol/winrm` | 构造 `http.Transport` | 只用于 HTTPS：`DialContext` 固定走 `ConnectAddr`、`Proxy` 为空；配单测断言它不拨别的地址、不走代理 |
  | `protocol/winrm` | `mwinrm.NewEndpoint`、`mwinrm.NewEncryptionWithSettings`、`mwinrm.NewClientWithParameters` | HTTP 的 NTLM / Kerberos 消息加密只有库里有实现，库自己建传输并拨号。约束与单测见第 5 块 |
  | `protocol/winrm` | `http.ProxyFromEnvironment` | 只用来在连接前判断「这个地址会不会被代理」，命中就拒绝；不把它设进任何传输 |
  | `protocol/kerb` | gokrb5 的 `client.NewWithPassword` | 库自己拨 KDC；只喂 IP 字面量并关掉 DNS 发现。约束与单测见第 5 块 |
  | `internal/access` | `net.Resolver` 的 `LookupHost` / `LookupSRV` | 只解析；不得出现任何拨号符号 |
  | `protocol/ldapx`（仅 `sspi_windows.go`） | go-ldap `gssapi` 的 `NewSSPIClient`、`NewSSPIClientWithChannelBinding` | Windows 上用当前登录身份绑定（现有功能）。它不接收地址：票据由操作系统取，KDC 由系统自己定位，见「不能保证的」 |

  `protocol/sshx` 不在名单里，`protocol/ldapx` 除 SSPI 那一项外也不在：它们在 `ConnectAddr` 给的连接上起协议握手，不需要任何拨号符号。名单里的每一项都对应一条单测，名单与单测在同一个 PR 里增减。
- **存放位置**：第 1 块的规则——服务层、组合根与 IPC 层的字段和包级变量里没有 `dialaddr.Addr`。
- **叶子包**：`internal/dialaddr` 只导入标准库（加进现有的导入规则表），导出符号集合固定。

**5. 库自己拨号的两处：`archtest` 看不进去，换一种办法约束**

`archtest` 只能检查我们自己的代码引用了哪些符号，看不到库的内部。下面两处，拨号发生在库里：

| 位置 | 库在做什么 | 约束 | 单测（在各自的协议包里） |
| --- | --- | --- | --- |
| `winrm`，HTTP + NTLM / Kerberos | `mwinrm.NewEncryptionWithSettings` 得到的传输在库内部建：自己的 `net.Dialer`，`http.Transport` 的 `Proxy` 取 `http.ProxyFromEnvironment`。库只在另外几个构造函数上接受外部的拨号函数或代理函数，消息加密这条路径上给不进去 | 交给库的主机是 `dialaddr.Addr` 的 IP 字面量，库没有名字可解析；SPN 单独给（`KrbSpn`），仍用名字；系统代理见下 | `Host` 填一个解析不了的名字（`.invalid`），`Addr` 填本机监听的地址 → 请求到达这个监听；断言请求 URL 的主机是 IP 字面量 |
| `kerb`（以及经它取票据的 `winrm`） | gokrb5 按 krb5 配置里的 `kdc` 条目自己解析并拨号（UDP 与 TCP） | 配置里的 `kdc` 只写 Guard 给出的 IP 字面量，`dns_lookup_kdc`、`dns_lookup_realm` 都关；`[realms]` 只有 `AuthorizeKDC` / `AuthorizeDomainDial` 返回的 realm | 断言生成的配置里没有主机名、没有名单外的 realm；向一个没列出的 realm 取票据报错而不是去发现 |

**系统代理：命中就拒绝，不做「替用户关掉代理」。** WinRM 走 HTTP 时，如果进程环境里配了代理（`HTTP_PROXY` 等），库会把请求连同 NTLM / Kerberos 握手一起发给代理：这一跳不在 Guard 的判定里，NTLM 握手还可以被中继。两个办法里选拒绝：

- **选：连接前检查，命中就拒绝。** 建连接之前，用与库相同的标准库函数 `http.ProxyFromEnvironment` 对 `http://<IP>:<端口>/wsman` 判一次（标准库对环境变量只读取一次并缓存，我们与库看到的是同一份结果）；返回了代理就不建连接，返回结构化错误，提示改用 HTTPS 或把这个地址加进 `NO_PROXY`。错误码与文案由 PR-A2 定，文案走 i18n。
- **不选：显式禁用代理。** 这条路径上库不接受代理函数，能做的只有在进程启动时改环境变量——那是全进程的副作用，会改掉用户有意配置的行为，还会被子进程继承，与「启动无副作用」的约定相冲突。
- 范围：只有 HTTP 模式受影响。HTTPS 模式的传输是我们自己的，`Proxy` 为空，本来就不走代理；SSH、LDAP、Kerberos 不经 HTTP。Go 只认环境变量，不读操作系统的代理设置，回环地址从不走代理。
- 单测：检查函数做成可注入的（标准库对环境的缓存让测试没法靠改环境变量覆盖两种情况），注入「返回代理」→ 断言返回的是那个错误码、监听一个连接也没收到。


**这样能保证什么**

| 以后的连接器出了什么错 | 结果 |
| --- | --- |
| 动作漏标 `Remote: true` | `Check` 不做范围检查，但 `AuthorizeDial` 拒绝非 `Remote` 的 Grant → 拿不到地址 → 协议层入口调不了。表现是连接必然失败，第一次跑测试就会发现 |
| 不调 `Check` / `AuthorizeDial`，主机名取自入参 | 没有 `dialaddr.Addr`，协议层入口调不了；自己解析或拨号 → `archtest` 失败 |
| 把设备记录或入参里的 KDC、域控名字递给协议层 | 协议层只收地址，名字递不进去；地址只有 Guard 按域配置给 |
| 自己构造地址，或从入参、数据库里读地址 | `archtest` 失败；类型本身也没有反序列化入口 |
| 把拿到的地址存起来以后再用 | `archtest` 的存放位置检查失败 |
| 新增一个协议包并在里面直接拨号 | 不在名单里 → `archtest` 失败 |
| 引入或升级一个带拨号入口的库，调用了它新的构造函数 | 对已列出的库：默认禁止、按符号放行，CI 失败。对没列出的新库：见「不能保证的」，靠「新增依赖要在 PR 里说明」的评审 |
| 运行环境配了 HTTP 代理 | WinRM 的 HTTP 模式连接前检查并拒绝；HTTPS 模式不走代理 |

**不能保证的**：

- 用 `reflect` / `unsafe` 伪造地址、用 `os/exec` 调外部客户端、引入一个自带拨号入口而又不在禁止清单里的新依赖、直接改 `archtest` 的名单——都绕得过去。它们都是评审里看得见的改动；新增网络类依赖时要同步补禁止清单（AGENTS.md 已要求新增依赖在 PR 里说明）。
- 地址不绑定资产：一段同时持有两台已授权设备地址的代码把它们用反了，类型检查不出来。靠存放位置的限制把地址的寿命压到一次调用之内，并靠各连接器的行为测试。
- **库内部的拨号不在 `archtest` 的视野里**。`masterzen/winrm` 的 HTTP 传输与 gokrb5 拨 KDC，靠的是第 5 块的两条约束（只喂 IP 字面量、代理命中就拒绝）和对应的单测，不是结构检查。库升级后行为变了（比如开始读别的环境变量、自己做 SRV 发现），单测是唯一的防线；这两个库的版本升级单独开 PR，评审时重跑这些单测。
- 名单里的包自己写错（比如 `winrm` 的 HTTPS `DialContext` 没有固定地址）。靠名单表里列的那几条单测。
- **Windows 上的 SSPI 绑定**（`internal/protocol/ldapx/sspi_windows.go`，现有功能）：票据由操作系统取，KDC 由系统的 LSA 自己定位，不经 Guard，也没有地址可钉。它用的是当前登录身份，不发送本应用保管的口令，目标仍是 `AuthorizeDomainDial` 给出的域控；风险低，但「解析都在 Guard」对它不成立，这里明说。
- **没有配置 KDC 时的 SRV 发现信任 DNS**。`AuthorizeKDC` / `AuthorizeDomainDial` 在域配置没填 KDC 时按 realm 做 SRV 发现，发现到谁就把预认证数据发给谁；§2.5 第 2 步的「按实际 IP 复判」只针对设备地址，不针对 KDC。这是目录连接的现有行为，这次没有收紧，也没有放宽；要防 DNS 被污染，就在域配置里显式填 KDC（域记录里已有 KDC 这一项）。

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
| `internal/store` + `migrations/sqlite` + `sqlite` + `storetest` | 新迁移；`ScopeRepo`（规则与域闸门的增删查）；`AssetRepo`：只写授权状态的方法（仅范围重算调用）、用户一侧按列写的方法（手工设备的用户列、IP 及其来源与时间，`field_meta` 按键合并），**删除整行 `Update`**（§2.4、§7.1） | 现有 `InTx`、迁移机制、`storetest` 的仓库契约测试；#102 的 `UpdateDirectory` / `ClaimOrphan` 与按键合并 `field_meta` 的写法 |
| `internal/access` | `ActionSpec.Remote`、`TargetAsset`、新动作 `asset.authorize` / `asset.deauthorize`、范围判定纯函数（`scope.go`）、`check()` 的范围检查与确认后复判、`Grant.DialHost`、`AuthorizeDial` / `AuthorizeKDC`（返回 `KDCRealm`，凭据 realm 只用来匹配本项目已配置的域）/ `AuthorizeDomainDial`（名字解析与 SRV 发现都在这里，`Resolver` 接口从 `netprobe` 挪来，`SetResolver`）、`StillInScope`/`PartitionInScope`、错误码 `access.out_of_scope` | `Request.Reconfirm` 两级确认、`Targets/TargetsTotal/Digest/Risks`、确认后复判只读的写法、确认限流与冷却、`Grant.Finish` 记录拒绝、`accesstest` |
| `internal/service/asset` | `scope.go`：规则管理、`SetAuthorized`、预览、`scopeTx` 与重算、撤销通知；同步的重算放进 `defer`（写回已由 #102 改成 `UpdateDirectory`）；`Update` 与 CSV 导入改成按列写；`Create/Update/Import` 加「会不会落入范围」的判断；写 IP 的服务入口（带来源与时间，供 #25 回填，§2.6） | `write()` 的 Guard 包装、CSV 导入的 `ExpectDigest` 做法、`normIP`/`validHostname`、同步的收尾复核 |
| `internal/service/remote`（#103） | 就用它的会话池做统一登记（§3.4）：键加端口段、`lease()` 登记后复核、`RevokeAssets` / `CountByAssets`、范围清扫、按「资产 + 协议」回收（SSH 主机密钥变更用）；写明并测试「只在调用方的同步 `Get` 里拨号」；删除 `Deps.Authorizer`、`authorize()`、两个旧拒绝码、`Device` 里的主机名/地址/realm/KDC、`keepAlive`。#103 未合并时由 PR-A 建最小的一份（§10.1） | `internal/session` 的登记、拨号期间回收、空闲清扫；#103 已有的状态事件、`RecycleAll` 接线与 IPC；`internal/remote` 的会话契约 |
| `internal/service/domain` | `Delete` 从直接调用 `Domains().Delete` 改为 `InTx`：事务内调用组合根注入的钩子（`asset` 服务清理该域资产的 `kind='asset'` 行并重算），提交后发撤销通知。连接、连接测试、取证书改为先 `AuthorizeDomainDial` 再拨号，候选域控的顺序与重试留在这里（§3.5） | 现有 `OnChange` 钩子的接线方式 |
| `internal/remote`、`internal/service/sshconn`（master） | 删除 `Device`/`DeviceAuthorizer`/`DenyAll` 与 `remote.device_not_authorized`；入参只留资产 ID；接入 `DialHost`/`AuthorizeDial`；会话经统一的池取得；替换或删除已知主机密钥成功后回收该资产的 SSH 会话（§3.3、§3.4、§10.1） | 已有的 `DialFunc`/`FetchFunc` 注入点、`guarded` 包装、`deploy/ssh-lab` |
| `internal/ipc` | `AssetService.SetAuthorized / AuthorizePreview / Scope`；`AccessService.ListScopes / PreviewScope / AddScope / RemoveScope / SetDomainScope`（ARCHITECTURE §7.1 已把「授权清单」划给这两个服务）；`surface_test.go`、`docs/ipc.md` 同步 | `AppError` 编码、现有 `access:changed` 事件（范围变更后发它，不新增事件） |
| `internal/platform` | **不改**。确认框渲染已满足需要 | `NativeConfirmer`、`sanitize` |
| `internal/audit` / `internal/redact` | 不改；范围相关 detail 不含敏感属性 | 两段式审计 |
| `internal/session` | **小改**：加 `Hold`（按代际的占用计数，`Sweep` 跳过被占用的条目）与 `KeysWhere`（列出存活条目的键），都是通用接口（§3.4）；#103 加的 `Touch` 不保留。现有方法的行为不变，LDAP 连接池不受影响 | `Manager.Get/RecycleWhere/Recycle`、拨号前登记与 `epoch`、`Invalidate` 按代际的写法 |
| `internal/dialaddr`（新） | Guard 判定后才给得出的地址类型（§3.5） | —— |
| `protocol/netprobe`、`sshx`、`winrm`（#103）、`ldapx`、`kerb` | 全部对外拨号入口只收 `dialaddr.Addr`（§3.5）：`netprobe` 只留不解析的 `ConnectAddr`，按名字的 `Connect` 与 `Resolver` 删除；`sshx.Endpoint`、`winrm.Target`、`ldapx.Endpoint` 的 `Addr` 改类型且必填，各自的解析器字段删除；`kerb` 的 KDC 改为地址，SRV 发现挪走；`winrm` 自己建的 HTTPS 传输与 `Probe` 固定拨钉住的地址；HTTP 模式（NTLM / Kerberos 报文加密）的传输由第三方库在内部建，只把钉住的 IP 字面量交给它，命中系统代理时拒绝连接；`kerb` 与 `winrm` 生成的 krb5 配置只写 Guard 给出的 KDC 的 IP 字面量（§3.5 第 5 块）。这些包的集成 / `winhost` 测试改为在测试文件里构造地址 | 现有「`Addr` 非空就直连」的路径、`diag` 的阶段报告 |
| 其余 `protocol/*`（不拨号的包） | **不改** | —— |
| `internal/app` | 接线：`Assets.OnScopeRevoked(Remote.RevokeAssets)`、删域钩子；`remote.go`（#103）不再用设备记录里的主机名、地址、KDC 组 `winrm.Target`；`Devices` 接口由 `asset` 服务的适配器实现并在这里接上（§3.3） | `Domain.OnChange` 的同款写法 |
| `internal/archtest` | 新增检查（§3.5）：`dialaddr.Authorized` 的调用方；禁止的解析与拨号符号及「包 × 符号」例外名单（按 `go/types` 判定）；第三方库的构造入口默认禁止、按符号放行，`masterzen/winrm` 只许 `protocol/winrm` 导入；`dialaddr.Addr` 的存放位置；`internal/dialaddr` 只导入标准库且导出符号固定。现有分层检查应继续通过（`access` 不得导入 `service/*`；`internal/remote` 不依赖权限与存储；#103 加的「`service` 不直接依赖 `protocol/winrm`」） | `policy_test.go` 的「种入违例」自检、`archtest_test.go` 的导入规则表 |
| `frontend` | 设置页「项目与范围」小节、规则对话框、授权确认组件、`access.out_of_scope` 与 `asset.scope_*` 错误文案（两份 i18n，键集合一致）；删除 `err.remote.device_not_authorized`、`err.remote.device_unauthorized`、`err.remote.authorizer_failed`；计算机详情与授权原因里显示 IP 的来源与时间（§2.6） | DESIGN.md §3 的 `Dialog`/`AlertDialog`、`VirtualList`、`Notice`、`ErrorState`、`toAppError`、现有设置页结构 |
| 文档 | ARCHITECTURE §3.1（范围检查步骤、动作表）、§3.3（远程会话登记）、§5.2、§6.3、§7.1、§8.3、§13.1、§14；`docs/ipc.md`；HANDOFF 的 #24 行里关于同步连接的表述（#91 N3） | —— |

不引入新依赖（`net/netip`、`crypto/sha256`、`go/types` 都在标准库）。

## 7. 边界情况

### 7.1 资产写入与授权并发（#91 N1、#102 N-a）

- **同步一侧（#91 N1，由 #102 修）**：根因是同步用内存里的旧行整行写回。#102 把同步的写回全部改成 `UpdateDirectory`，`UPDATE` 语句只列目录来源列，`field_meta` 只按目录来源的键合并；`authorization`、`note`、`ip` 不在任何同步语句里。
- **用户一侧（#102 N-a，PR-A 修）**：反方向的同一个问题。`Service.Update` 与 CSV 导入读出整行、改内存副本、再整行 `Update`；读与写之间插进一次同步，就把旧的操作系统、OU、`dir_usn`、`field_meta` 写回去（增量同步要等对象再变或全量同步才会改正）；插进一次撤销，就把 `authorization` 写回成已授权。修法：
  - 用户一侧只写用户拥有的列——手工设备的主机名、FQDN、操作系统等录入项，目录设备只有 IP；备注、标签、收藏已经是单独的写入；`field_meta` 只合并本次写的那几个键，写法照 #102 的 `UpdateDirectory`。
  - `authorization` 不在任何用户一侧的语句里，只由范围重算写。
  - 从 `AssetRepo` 接口里**删除整行 `Update`**，`storetest` 的契约测试随之改写。以后新增的写入想整行写也没有方法可调。
- 必须有的测试（两个方向各一条，都用 #102 引入的「读完之后、写回之前插入回调」的测试钩子）：
  - 同步读完旧行之后撤销授权并改备注 → 同步结束后仍是未授权、备注是新值（#102 已有）。
  - 用户改 IP 的读与写之间插入一次同步和一次撤销 → 目录列是同步写的新值、`dir_usn` 没有回退、仍是未授权；CSV 导入同样测一遍。
- **重算放在 `defer` 里**：`doSync` 无论正常结束、中途出错、因 DC 变化放弃本轮还是被取消，退出前都对已经写入的部分重算并发撤销通知（用不随调用方取消的 ctx，带超时）。否则已被部分同步移出范围的设备，会话要等清扫才断开。同步期间物化列可能短暂滞后，但 Guard 是实时判定，不会因此放行。

### 7.2 域删除与重建

- 删域（`service/domain.Delete` 改为事务，§6）：`domain_scopes` 与绑定该域的规则由外键级联删除；资产保留为孤儿（`domain_id` 置空）；**同一事务**里删除这些资产的 `kind='asset'` 行并重算（物化列置为未授权）；提交后通知撤销（关闭会话）。用 Go 里的显式事务做，不用触发器。
- 同名域重新加入：#24 的孤儿认领照旧核对域 SID。认领在 `scopeTx` 里做：`ClaimOrphan` 不再自己写 `authorization`（§2.4），认领分支清掉这台资产的 `kind='asset'` 行，随后的重算给出结果——域闸门是新域的、默认关着，所以结果是未授权。「授权不随域重建继承」由判定保证，不靠认领语句里的一次赋值。
- **哪些不随重建继承、哪些保留**：按资产的授权、绑定该域的规则、域闸门——都不继承，需要重新授权。`domain_id` 为空的**项目级** `hostname`/`cidr` 规则与域无关，会保留下来：重建后只要域闸门还关着，被认领的资产就仍是未授权；重新打开域闸门时，匹配这些规则的设备会立刻获得授权。开闸门是 `asset.authorize`（两级确认），它的预览必须单独列出「因项目级规则将自动获授权」的设备，确认框的风险项里也写明。
- 域 SID 不一致的孤儿不认领（现状），它们保持未授权。#91 N2/N3（告警聚合、集成用例断言真实域 SID、复用 `secdesc.SplitDomainSID`）由 #102 处理。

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
- 台账 IP 由谁写、多久刷新、陈旧时会怎样：§2.6。
- IPv6、IPv4 映射地址、带 zone 的链路本地地址的处理见 §2.3。

### 7.6 只读模式与写模式到期

- 只读：授权类操作被 `access.read_only` 拒绝；撤销类可用；范围内设备的远程动作是否可用由各动作自己的 `Write` 标记决定，与范围检查无关。
- 域级只读（某个域设为只读）不影响该域设备的远程动作，也不影响撤销（T11）。
- 确认框开着的时候写模式到期：Guard 现有的「确认后复判只读」会拒绝，状态不变。
- 写模式到期**不**撤销已有授权，也不因范围原因断开会话（会话在切回只读时是否回收，按 ARCHITECTURE §3.3 走会话池的 `RecycleAll`）。授权清单存在库里，重启后仍然有效。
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

## 8. 取舍点

**T1–T17：已决定（负责人 2026-12-01，全部按推荐）。** 下表「决定」一栏就是当时的推荐。两点说明：

- **T16** 的原则没变（一份登记、放在 `internal/service/remote`、键的写法、撤销即关闭），**由谁引入在决定之后变了**，随计划复审确认：#103 已经在同一个包里带来了会话池，改为复用它而不是由 PR-A 另建。
- **T17** 是第三次修订新增的，负责人随后单独答复「按推荐」。第四次修订按协调者转达的负责人决定细化了一处：KDC 只能来自**本项目里已配置且域闸门打开的域**，可用的集合是「资产所属域 ∪ 凭据 realm 对应的域」；凭据的 realm 只用来在这个集合里匹配，不能引入新的 KDC。

| # | 问题 | 决定（即原推荐） | 未采用的备选 |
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
| T12 | 拨号地址的来源 | **只取台账**：入参只有资产 ID，主机名由资产记录推导，地址只能来自 `AuthorizeDial`；`sshconn` 的 `Target.Host` 与 `ConnectInput.Addr`、#103 的 `Device.Host` / `Addr` 删除，实验环境改用「IP 为靶机地址的手工设备」 | 备选：保留实验用的地址覆盖，但覆盖值也必须过 `AuthorizeDial` 且命中一条 `cidr`/`asset` 规则——多一条只为测试存在的路径 |
| T13 | 两套窄接口与拒绝码合一 | **保留 Guard 这一套**（`Remote` 标记 + `access.out_of_scope`），删除 `remote.DeviceAuthorizer`/`DenyAll` 与三个旧拒绝码（`remote.device_not_authorized`，以及 #103 的 `remote.device_unauthorized`、`remote.authorizer_failed`），清单见 §10.1 | 备选：保留 `DeviceAuthorizer`，由 `asset` 服务实现它——检查发生在 Guard 之外，每个连接器都要记得调用并自己写拒绝审计，`exec`/`shell` 的逐次复核也要各自实现 |
| T14 | 没有登记为资产的临时目标（#100 允许 `AssetID` 为空） | **P3 一律拒绝**：先登记为手工设备并授权 | 备选：允许临时目标，按 `host:port` 单独授权——需要第二套不挂在资产上的授权与审计模型 |
| T15 | 台账 IP 与解析出的 IP 不一致 | **手工设备拒绝**（有台账 IP 时只拨台账 IP；主机名能解析且结果不含它就拒绝）；**目录设备不拒绝，只记审计** | 备选 A：都只记审计——手工设备的主机名一旦被改指向，连接跟着走。备选 B：都拒绝——目录设备的 IP 多半是动态的，台账 IP 一过期就连不上 |
| T16 | 远程会话登记由谁引入、键怎么定 | **只有一份登记，在 `internal/service/remote`**，键为「项目\|资产\|协议\|端口\|凭据」，SSH 与 WinRM 共用；撤销按资产回收。决定时写的是「由 PR-A 引入 `Sessions`」；#103 已在同一个包里实现了会话池，**现改为复用 #103 的池**，PR-A 补端口段、按资产回收与范围复核（§3.4）。#103 晚于 PR-A 合并时，由 PR-A 先建最小的一份 | 备选：PR-A 照原样另建 `Sessions`，与 #103 的池并存——两份登记，撤销、计数、清扫、锁屏回收都要做两遍 |
| T17 | 远程连接用 Kerberos 时（WinRM），realm 与 KDC 从哪来 | **只取本项目里已配置且域闸门打开的域的域配置**：资产所属域，加上凭据 realm 对应的域（跨域或信任场景下凭据在另一个域里）。凭据的 realm 只用来匹配，匹配不上、对应的域闸门关着或匹配到多个 → `access.out_of_scope`。地址由 Guard 解析给出（§2.5、§3.3）；设备记录与入参里没有 KDC。手工设备没有所属域，Phase 3 不支持 Kerberos | 备选：KDC 可以按设备指定，但当作单独的远程目标来授权（必须命中一条 `cidr` 或 `asset` 允许规则）——能覆盖「非域成员设备用 Kerberos」这种少见情形，要多一套判定与确认。不可取的是 #103 的现状：KDC 名字出自设备记录、realm 出自凭据且不校验，Kerberos 预认证会把口令派生的数据发给它。已知限制：信任路径要经过第三个域（未在本项目配置）时 Phase 3 不支持 |

**T4 的最终口径（已决定），以及它与 #26 评论原话的差异**

- #26 评论的原话：`SetAuthorized` 是独立高风险动作，**必须受只读约束**并走两级原生确认，不得复用 `asset.write` 豁免。原话没有区分方向，字面上 `SetAuthorized(ids, false)` 也在其中。
- 最终口径：只有**授权方向**（`SetAuthorized(ids, true)`、新增允许规则、删除排除规则、打开域闸门）按原话执行；**撤销方向**用另一个动作 `asset.deauthorize`，不受全局只读约束、不弹原生确认框、照常两段审计。两者都不复用 `asset.write` 的豁免。
- 这改了需求原文。依据是 ARCHITECTURE §3.1 已有的先例「收紧类变更不需要确认，但同样写审计」（回到只读、恢复 TLS 校验等），以及紧急止损不应被写模式到期或确认框冷却挡住。
- 撤销不是没有代价：它会**打断在跑的命令**（例如执行到一半的修复脚本）。所以页面内确认要列出「将断开 N 个会话」，审计结果记录关闭的会话数。
- 这个差异已在 #26 上留评论说明。PR-A 里要同步的地方：#26 的验收条目、本文 §9.7、ARCHITECTURE §3.1 的动作表。

## 9. 验收标准与验证方式

对应 #26 的三条验收，加上评审登记的补充项。**不以单测通过代替实测**。#28 的 SSH 连接器已经在 master，9.3 由 PR-A 自己跑并在 PR 里贴输出；标了「联合」的条目需要 #25、#27 的连接器在，#26 先合并的话由后合并的 PR 补上实测并贴输出。

### 9.1 单元测试（`go test ./internal/access/... ./internal/store/... ./internal/service/asset/... ./internal/service/remote/... ./internal/session/... ./internal/ipc/...`）

- **判定函数**（表驱动）：排除优先；四种规则各自的命中与不命中；域闸门未开；孤儿；目录已删除；手工设备不被 `hostname` 允许规则命中、但被 `hostname` 排除规则命中；主机名大小写、FQDN 与短名、通配符不跨标签、无字面字符的模式被拒；CIDR 的 IPv4/IPv6/映射地址、无 IP 不匹配、`/0` 被拒；DN 子树按 RDN 比较（`OU=A,DC=x` 不匹配 `OU=BA,DC=x`）。
- **Guard**：远程动作缺资产目标或 `TargetType` 不是 `asset` → 拒绝；未授权 → `access.out_of_scope` 且审计里有一条拒绝判定；已授权 → 审计 detail 带命中规则，`TargetHost` 是台账里的名字而不是调用方填的；`mcp:*` 与 `system` 调 `asset.authorize` 被拒；只读下 `asset.authorize` → `access.read_only`、`asset.deauthorize` 放行；域级只读不拦远程动作也不拦撤销；两级确认——假 `Confirmer` 记录到 Stage 1/2 与 2/2，任一级取消则状态不变；确认期间写模式到期 → 不生效；**假 `Confirmer` 在确认回调里撤销授权 → 高风险远程请求被拒（确认后重判范围）**。
- **拨号判定**（给 Guard 注入假解析器）：`AuthorizeDial` 拒绝非 `Remote` 的 Grant；被解析的名字等于 `DialHost()`，且只解析一次；解析失败返回的是 DNS 阶段的错误而不是拒绝；DNS 指进排除网段 → 拒绝；手工设备解析结果不含台账 IP → 拒绝，解析失败 → 只返回台账 IP；目录设备台账 IP 与实际不同 → 放行且 detail 里有两个地址；只靠 `cidr` 允许的设备实际地址出了前缀 → 拒绝；IP 冲突 → 拒绝。`AuthorizeKDC`：资产没有所属域 → 拒绝；返回的 realm 与地址出自域配置（没配时出自对 realm 的 SRV 发现）；凭据的 realm 与资产所属域相同或为空 → 只返回一个域；凭据的 realm 对应本项目另一个已开闸门的域 → 返回两个域；对应的域闸门没开、项目里没有这个 realm、匹配到多条、realm 属于别的项目的域 → 拒绝且原因指明凭据的 realm；手工设备 → 拒绝；拒绝非 `Remote` 的 Grant。`AuthorizeDomainDial`：拒绝 `Remote` 动作与不拨号的动作的 Grant；域已保存时用的是域记录里的名字，请求里另外申报的名字不起作用。
- **存储**：迁移可从上一版本升级；外键级联（删域、删资产）；唯一约束与 `kind='asset'` 行 `domain_id` 必须为空的 CHECK；`UpdateDirectory` 不动 `authorization`/`note`；用户一侧按列写的方法不动目录来源列与 `authorization`，`field_meta` 只合并写到的键；写 IP 时来源与时间一并落库；`Create` 传入「已授权」→ 落库仍是未授权；`ClaimOrphan` 不改 `authorization`；约定测试：`internal/store/sqlite` 里只有范围重算那一个方法的语句写 `authorization`。
- **服务**：§7.1 的两条并发用例（同步方向与用户编辑 / 导入方向）；**IP 回填入口：回填的地址落进排除网段 → 撤销回调收到这台设备；回填不会让未授权设备变成已授权**；**同步在中途返回错误时，已写入的部分仍被重算、撤销回调收到对应资产**；孤儿认领、手工设备被认领后显式授权行被清除；预览后有变更 → 提交直接返回 `asset.scope_stale`；**假 `Confirmer` 在确认回调里触发一次改变受影响集合的写入 → 提交返回 `asset.scope_stale` 且库里没有任何变化**；手工设备改 IP 落入允许网段时走 `asset.authorize`；删域在一个事务里清掉按资产的授权并通知撤销；`scopeTx` 约定测试（§2.4）；物化列与实时判定一致。
- **会话池**（真实 `session.Manager` + `_test.go` 里的假会话）：撤销后对应资产的会话被关闭、别的资产不受影响，返回的关闭数正确；SSH 与 WinRM 两种协议的会话在同一次按资产撤销里都被关闭；同一资产不同端口是两条会话；**拨号进行中撤销 → 建成的连接被关闭、不入池**；**连接建成后、交给调用方之前撤销（在复核前后两个时点各测一次）→ 调用方拿不到可用会话**；有打开的终端时（`Hold` 未释放）不被空闲清扫回收，但撤销仍能强制关闭它；**回收后同一个键重建：拿旧代际去 `Hold` 返回 `ok = false`，旧的 `release` 不改变新连接的占用数**；**池不在后台拨号：没有调用方的 `Get` 时，清扫、回收、状态事件都不触发拨号闭包（计数为 0）**；并发复用同一个键时只拨一次，后到的调用方的审计 detail 标明「复用已有会话」；替换或删除 SSH 已知主机密钥后，该资产的 SSH 会话被关闭、WinRM 会话不受影响。
- **直接 IPC 调用**：不经界面，直接调绑定方法——只读模式下 `AssetService.SetAuthorized(ids, true)` 返回 `access.read_only`；写模式下假确认器拒绝则不生效。远程入口的直接 IPC 用例随各入口落地：在 `internal/ipc` 里维护一张「远程 IPC 方法 → 用未授权资产调用」的表驱动测试，并断言表里的方法集合等于 `RemoteService` 的导出方法集合（反射计算，不写死条数），新增远程方法忘了加用例就会失败；同一张表断言这些方法的入参类型里没有主机名与地址字段。`AssetService.Probe`（#25）同理。
- **结构检查**（`go test ./internal/archtest/...`）：§3.5 的各项检查在现有代码上通过；自检用例里种入的违例逐个被抓到——服务包里调用 `dialaddr.Authorized`；新协议包里直接 `net.Dial`；连接器包里自己 `LookupHost`；给 `net` 起别名后写 `Dialer{}` 零值；`tls.Dial`；零值 `http.Transport`；`net.ResolveTCPAddr`；服务层结构体字段里放 `dialaddr.Addr`（直接放与嵌套在别的类型里各一例）；`internal/dialaddr` 多出一个导出符号；`internal/access` 里出现拨号符号；`protocol/winrm` 以外的包导入 `masterzen/winrm`；`protocol/winrm` 里调用名单之外的库构造函数；`protocol/kerb` 以外调用 gokrb5 的客户端构造函数；协议包里用 `*ssh.Client` 的转发拨号方法；导入 `net/smtp`。
- **协议层**（`go test ./internal/protocol/...`）：`ConnectAddr` 对零值地址报错且监听器收到 0 个连接、全程不碰解析器；`sshx`、`winrm`、`ldapx` 在 `Host` 指向别处时仍只拨 `Addr`（WinRM 用本地监听器分别验证：自建的 HTTPS 传输、`Probe` 的各阶段、**HTTP + NTLM 模式下第三方库收到的端点主机是钉住的 IP 字面量**，`Host` 填一个解析不了的名字时连接照样到达监听器）；**HTTP 模式命中代理（注入的代理判定函数返回非空）→ 连接被拒绝、监听器收到 0 个连接；`NO_PROXY` 覆盖该地址 → 放行**；`kerb` 与 `winrm` 生成的 krb5 配置里 `kdc` / `admin_server` 只有 Guard 给出的 IP 字面量、没有主机名，`dns_lookup_kdc` 与 `dns_lookup_realm` 关闭，KDC 为空时报错而不是去发现；各协议的会话 `Close` 之后不再拨号。
- **连接器**（`sshconn`，以及 #103 的 `service/remote`）：未授权资产、非 `Remote` Grant → 注入的拨号函数调用 0 次；撤销授权后 `ForgetKnownHost` 仍然可用；WinRM 的连接测试（`Probe`）对未授权资产同样 0 次拨号，且不向任何 KDC 发包；凭据的 realm 不属于本项目已配置的域 → `access.out_of_scope`、0 次拨号；连接配置的存储里写不进主机名、地址、realm、KDC（结构体里没有这些字段）。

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

### 9.3 SSH 靶场（`deploy/ssh-lab`，PR-A 自己跑）

靶机登记为手工设备（IP 填靶场地址，端口用靶场端口），不使用任何地址覆盖参数。

1. 不授权 → 连接被 `access.out_of_scope` 拒绝，审计有记录，**靶机上没有任何连接到达**（在测试里用一个只计数 `Accept` 的本地监听器当目标来证明）。
2. 按资产授权 → 连接成功，执行 `id` 有输出。
3. 撤销 → 已建立的会话被关闭（`remote:status` 带原因），再次执行被拒；之后仍能删除该主机的已知主机密钥。
4. 改用 `cidr` 允许规则（覆盖靶机地址）授权 → 可连接；再加一条覆盖该地址的排除规则 → 新连接在拨号前被拒，已有会话被关闭。
5. 给这台手工设备填一个主机名，注入给 Guard 的假解析器把它指到另一个监听器 → 拒绝，另一个监听器收到 0 个连接；断言解析只发生一次、拨的是判定通过的地址。

### 9.4 winhost（联合，CI `windows-latest` 本机 WinRM，依赖 #27）

与 9.3 的 1–3 相同，协议换成 WinRM（对本机）：未授权被拒且没有 WS-Man 请求发出（用只计数的本地监听器当目标来证明）→ 授权后 `hostname` 有输出 → 撤销后 shell 被关闭。HTTPS 与 HTTP + NTLM（报文加密）两种模式各跑一遍；HTTP 模式另断言交给第三方库的端点主机是 IP 字面量，以及设了代理环境变量时连接被拒绝、监听器收到 0 个连接。CI 的 `winhost` job 目前只跑 `./internal/protocol/...`，需要由 #27 或届时的 PR 把 `./internal/service/...` 加进去。再加一步：同一台资产上同时有 SSH 与 WinRM 会话时（SSH 用假会话即可），撤销一次两者都被关闭。

### 9.5 winlab（本机域实验环境，不进 CI）

域成员机 + Kerberos WinRM 上重复 9.2 的第 2、3 步与 9.4，HTTPS 与 HTTP（报文加密）两种模式各跑一遍。另断言：Kerberos 的请求只发往域配置里的 KDC（T17）；HTTP 模式下抓包看到的 TCP 目的地址只有钉住的设备 IP 与这些 KDC；设了 `HTTP_PROXY` 时 HTTP 模式被拒绝。**没跑就在 PR 里明说**。

### 9.6 界面实测（PR-B）

`bun run dev` 实际操作并贴截图：设置里新增 OU 规则 → 页面内清单 → 两级原生确认框（两张截图，核对摘要一致）→ 规则生效；只读模式下授权按钮禁用且直接调用返回 `access.read_only`；撤销在只读下可用，确认里显示将断开的会话数。前端单测只覆盖有行为的部分（预览过期后的重试、错误码到文案与出路的映射、只读下的禁用态），`bun run --cwd frontend test <相关文件>`。原生确认框在 Windows/macOS 上的实际外观靠 CI 产物或实机截图，不能实测的在 PR 里明说。

### 9.7 与 #26 验收条目的对应

| #26 验收 | 证据 |
| --- | --- |
| 未授权设备的探测/连接/执行全部被 Guard 拒绝并审计（含直接 IPC 调用） | 9.1 的 Guard、拨号判定与直接 IPC 用例（#26 自己）；9.3 的第 1 步（PR-A）；9.4 的第 1 步（联合） |
| 授权范围变更写审计 | 9.1、9.2：每次变更后查询审计表断言判定与结果两段 |
| 撤销授权后已建立的会话被关闭 | 9.1 的会话池用例与 9.3 的第 3 步（PR-A）；9.4 的第 3 步（联合） |
| （评论）`SetAuthorized` 受只读约束、两级原生确认 | 9.1、9.6——授权方向按原话。撤销方向按 T4 的最终口径（不受只读约束、不弹原生确认、两段审计），证据是 9.1 的「只读下 `asset.deauthorize` 放行」与 9.6 |
| （评论）授权不随域重建继承 | 9.2 第 5 步 |
| （#91 N1、#102 N-a）同步或用户编辑期间撤销授权，之后仍未授权 | 9.1 的两条并发用例 |

## 10. 拆分与顺序

T1–T17 已决定（§8）。PR-A 在本计划复审通过后启动。预期 #103 先于 PR-A 合并，下面的顺序按这个情况写；反过来的情况见 §10.1 末尾。

1. **PR-0 = #102（已合并）**。#91 遗留的 N1–N3：`UpdateDirectory` / `ClaimOrphan`、并发测试、告警聚合、真实域 SID 断言。PR-A 以含它的 master 为基础。
2. **PR-A：范围后端**。体量比最初大了（多了目录侧收紧、会话池合并、用户一侧按列写），按下面的线拆成两个，顺序固定：
   - **PR-A1：收紧目录侧与公共部分**，在 #103 合并之后开。`internal/dialaddr`；`netprobe.ConnectAddr`；`ldapx`、`kerb` 的入口改类型；Guard 的解析器与 `AuthorizeDomainDial`；`domain` 服务改用它；`archtest` 的各项检查（远程一侧还没改完的包——`sshx`、`winrm`、按名字的 `netprobe.Connect`——先列进例外名单并注明「PR-A2 移除」）。它不涉及授权数据，也不放开任何东西，可以先合。
     - **`kerb.Config.KDCs` 改类型会牵动 `winrm`**（#103 的 `Probe` 调 `kerb.Login`，`buildConn` 用同一份 KDC 生成 krb5 配置）。为了让 master 一直能编译，A1 同时改这几处：`winrm.Target.KDCs` 改成「`dialaddr.Addr` + 端口」，`Probe` 传给 `kerb.Login` 的、`writeKrb5Conf` 写进配置的都是它；组合根（`internal/app/remote.go`）不再从设备记录取 KDC。`AuthorizeKDC` 要到 A2 才有，所以 A1 到 A2 之间组合根给不出 KDC，Kerberos 的 WinRM 连接报「没有可用的 KDC」——这段时间生产路径本来就被 `DenyAll` 挡着，没有回退。A1 不动 `winrm.Target.Addr` 与 HTTP 模式的处理，那是 A2 的 W4、W5。
   - **PR-A2：范围检查与切换**。迁移、判定函数、Guard 的范围检查与确认后复判、`DialHost` / `AuthorizeDial` / `AuthorizeKDC` / `StillInScope` / `PartitionInScope`；远程一侧的协议层收紧（`sshx`、`winrm`，含 HTTP 模式的 IP 字面量与代理拒绝），删除按名字的 `netprobe.Connect`；会话池与 `internal/session` 的两个小接口；`asset` 服务的范围管理、预览、`scopeTx`、撤销通知、按列写与 IP 写入入口；删域事务；IPC；`docs/ipc.md` 与 ARCHITECTURE 更新；9.1–9.3 的测试；§10.1 的必改清单与删除清单。
   - 若 PR-A2 还要再拆，只能把 IPC 与规则管理界面用的查询放到后一个 PR；§10.1 标了「不可拆」的几项必须留在一起。
3. **PR-B：界面**。设置「项目与范围」、规则对话框、授权确认组件、错误文案与 i18n、IP 来源与时间的显示、9.6 的截图。

### 10.1 PR-A 的必改清单：master（#100）与 #103（#27）

#100、#102 已合并，下面「master」一表的各项全部由 PR-A 落地。#103 还是草稿，预期先于 PR-A 合并，W 表按「它已在 master」写。位置按 master `25f89db`、#103 `441185f` 核对过；PR-A 开工时以当时的代码为准，按名字 `grep`，不照抄行号。

**master（#100 带进来的代码，以及目录侧）**

| # | 改动 | 落在 |
| --- | --- | --- |
| 1 | `internal/remote/remote.go`：删除 `Device`、`DeviceAuthorizer`、`DenyAll`（包里只留会话契约） | A2 |
| 2 | `sshconn`：`New` 去掉 `devices` 参数及默认值；`Connect` 与 `ReplaceHostKey` 去掉 `devices.Authorized` 与随后的 `Guard.Reject`；删除 `CodeDeviceNotAuthorized` | A2 |
| 3 | `sshconn.Target` 改为 `{ProjectID, AssetID 必填, Port}`；删除 `Host`、`ConnectInput.Addr`、`targetID()` 的 `host:port` 回退 | A2 |
| 4 | `remote.ssh_connect/exec/shell` 的请求改为 `TargetType: access.TargetAsset`、`TargetID: 资产 ID`；主机密钥三个动作的请求不变 | A2 |
| 5 | `actions.go`：`remote.ssh_connect`、`remote.exec`、`remote.shell` 置 `Remote: true`；主机密钥三个动作不置 | A2 |
| 6 | `connect()`：`AuthorizeDial(grant)` → `sshx.Endpoint{Host: grant.DialHost(), Addr: 通过的地址}`；多个地址按序尝试；`sshconn` 里不再有解析 | A2 |
| 7 | `Connect` 经统一的会话池取会话；`guarded.Close` 只放手自己的占用（§3.4） | A2 |
| 8 | 集成测试改为「手工设备 + 按资产授权」，不再用假授权器与 `Addr` 覆盖 | A2 |
| 9 | `protocol/sshx`：`Endpoint.Addr` 改为 `dialaddr.Addr` 且必填，删除 `Endpoint.Resolver`，`Dial` / `FetchHostKey` 走 `netprobe.ConnectAddr` | A2 |
| 10 | `protocol/netprobe`：新增 `ConnectAddr`（A1）；删除按名字的 `Connect` 与 `Resolver` 接口（A2，等最后一个调用方 `sshx` 改完） | A1 / A2 |
| 11 | 目录侧：`ldapx.Endpoint.Addr` 改类型、`NetDialer.Resolver` 删除；`kerb.Config` 的 KDC 改为地址、`Resolver` 与 SRV 发现删除，`winrm` 里用到它的几处一并改（见 §10 的 PR-A1）；`domain` 服务的连接、连接测试、取证书先 `AuthorizeDomainDial` | A1 |
| 12 | `internal/session`：`Hold`（按代际）与 `KeysWhere` | A2 |
| 13 | `AssetRepo` 删除整行 `Update`；`Service.Update` 与 CSV 导入按列写；写 IP 的入口；`Create` 的插入列去掉 `authorization`，`ClaimOrphan` 不再写它（§2.4、§2.6、§7.1） | A2 |
| 14 | `sshconn`：`remote.ssh_hostkey_replace` / `remote.ssh_hostkey_forget` 成功后回收该资产的 SSH 会话（§3.4） | A2 |

**#103（#27 WinRM）**

| # | 改动 |
| --- | --- |
| W1 | `service/remote`：删除 `Deps.Authorizer` 及其默认的 `remote.DenyAll{}`、`Service.authorize()`、`CodeDeviceUnauthorized`、`CodeAuthorizerFailed` |
| W2 | 请求改为 `TargetType: access.TargetAsset` + 资产 ID（现在是 `"device"`）；`remote.connect`、`remote.query` 置 `Remote: true`；`remote.exec` 用 master 已有的定义，不重复注册 |
| W3 | `Device` 删除 `Host`、`Addr`、`Realm`、`KDCs`；组合根（`internal/app/remote.go`）不再拿它们组 `winrm.Target`：`Host` ← `grant.DialHost()`，`Addr` ← `AuthorizeDial`，realm 与 KDC ← `AuthorizeKDC`（T17）。**凭据里的 realm 不再直接进 krb5 配置**：它作为 `credentialRealm` 交给 `AuthorizeKDC` 匹配本项目已配置的域，写进配置的 realm 与 KDC 都取返回值。**`Devices` 接口由谁实现**：`asset` 服务出一个适配器（资产 ID → 台账里的协议端口等连接配置），在组合根接上；#27 的连接配置存储里不得有主机名、地址、realm、KDC 字段（§3.3） |
| W4 | **`winrm` 协议层收紧**：`Target.Addr` 改为 `dialaddr.Addr` 且必填，删掉「`Addr` 为空就拨 `Host`」的分支。**HTTPS 模式**（自己建的 `http.Transport`）：`DialContext` 固定经 `netprobe.ConnectAddr` 拨钉住的地址，删掉自带的 `net.Dialer`，`Proxy` 保持为空。**HTTP 模式**（NTLM / Kerberos 报文加密，传输由 `masterzen/winrm` 在内部建，拨号器与代理都注入不进去）：交给库的端点主机一律是钉住地址的 IP 字面量（`addr.String()`），SPN 与显示用的名字另取 `DialHost()`；建连接前用标准库的 `http.ProxyFromEnvironment` 对 `http://<IP>:<端口>/wsman` 判一次，命中代理就**拒绝连接**并提示改用 HTTPS 或把该地址加进 `NO_PROXY`（取舍见 §3.5 第 5 块）。`Target.KDCs` 改为 Guard 给出的地址，krb5 配置只写 IP 字面量 |
| W5 | **`Probe` 改用钉住的地址**：不再自己 `LookupHost`、不再自带 `net.Dialer`；DNS 之后的每个阶段（TCP、TLS、HTTP、认证）都拨同一个 `dialaddr.Addr`，交给 `kerb.Login` 的 KDC 也是地址；HTTP 模式的认证阶段同样只给库 IP 字面量，并先做代理判定；DNS 阶段的诊断由服务层从 `AuthorizeDial` 的结果转报。连接测试同样先过 `Check(remote.connect)` 与 `AuthorizeDial`，一次性连接不进池 |
| W6 | **会话表并入统一登记**——就用 #103 的池（理由见 §3.4）：键加端口段；`lease()` 在登记完成后做 `StillInScope` 复核；`Forget(deviceID)` 换成 `RevokeAssets(projectID, assetIDs, reason)`；加 `CountByAssets` 与范围清扫；SSH 会话进同一个池；写明「只在调用方的同步 `Get` 里拨号」并配测试 |
| W7 | 占用改用 `Hold`：删除 `keepAlive`、`touchEvery` 与 `session.Manager.Touch` |
| W8 | 测试：去掉假授权器，改为「手工设备 + 按资产授权」；`winhost` 上 HTTP + NTLM 模式断言库拿到的是 IP 字面量、命中代理时被拒绝；CI 的 `winhost` job 加上 `./internal/service/...`（§9.4） |
| W9 | `archtest`：把 `protocol/winrm` 从 A1 的临时例外里移除，换成 §3.5 的按符号名单（`masterzen/winrm` 的构造入口 `NewEndpoint` / `NewEncryptionWithSettings` / `NewClientWithParameters`、`http.ProxyFromEnvironment`、自建 HTTPS 传输的 `http.Transport`），每一项配名单表里写的单测 |

**删除清单**（AGENTS.md「删除要彻底」：同一个 PR 里删调用方、测试、文案与文档，删完按旧名字 `grep`）

| 删什么 | 来自 | 连带要删或改的地方 |
| --- | --- | --- |
| `remote.Device`、`remote.DeviceAuthorizer`、`remote.DenyAll` | master | `sshconn.New` 的 `devices` 参数与默认值；#103 的 `Deps.Authorizer` 与默认值；两边测试里的假授权器 |
| 拒绝码 `remote.device_not_authorized`（`sshconn.CodeDeviceNotAuthorized`） | master | `sshconn` 里的两处使用（连接、替换主机密钥）；i18n 两份的 `err.remote.device_not_authorized`；`docs/ipc.md` 的错误码表 |
| 拒绝码 `remote.device_unauthorized`（`CodeDeviceUnauthorized`）、`remote.authorizer_failed`（`CodeAuthorizerFailed`） | #103 | `Service.authorize()`；i18n 两份各两个键；`docs/ipc.md` 里 `remote（#27）` 一行 |
| 对上述类型与码的文字描述 | 两者 | ARCHITECTURE §6.3 里 #28 与 #27 的两段；HANDOFF 里 #28、#27 的条目（届时还在的话） |
| 主机名与地址入参：`sshconn.Target.Host`、`ConnectInput.Addr`、`targetID()` 的 `host:port` 回退 | master | `ReplaceHostKey` 的入参；IPC 绑定与重新生成的 `frontend/src/mygo.ts` |
| `Device.Host`、`Device.Addr`、`Device.Realm`、`Device.KDCs` | #103 | 组合根里组 `winrm.Target` 的代码与「凭据 realm 直接写进 krb5 配置」的那条路径；IPC 入参；`mygo.ts` |
| 协议层的名字入口与解析器：`netprobe.Connect`（按名字）、`netprobe.Resolver`、`sshx.Endpoint.Resolver`、`ldapx.NetDialer.Resolver`、`kerb.Config.Resolver` 与 SRV 发现、`winrm` 的空 `Addr` 分支与自带拨号器、`winrm.Probe` 里的解析 | 两者 | 各协议包的测试改为在测试文件里构造地址 |
| 会话：`Service.Forget(deviceID)`、`keepAlive`、`touchEvery`、`session.Manager.Touch` | #103 | 调用方与对应测试 |
| 存储：整行的 `AssetRepo.Update`；`Create` 插入列里的 `authorization`、`ClaimOrphan` 里对它的赋值 | master | `Service.Update`、CSV 导入、`storetest` 契约测试 |

收尾时 `grep` 的旧名字：`DeviceAuthorizer`、`DenyAll`、`device_not_authorized`、`device_unauthorized`、`authorizer_failed`、`CodeDeviceNotAuthorized`、`CodeDeviceUnauthorized`、`CodeAuthorizerFailed`、`touchEvery`。

**不可拆**

- 删除 `DenyAll`（第 1、2 项，以及 #103 已在 master 时的 W1）、给远程动作置 `Remote: true`（第 5 项与 W2）必须与 Guard 的范围检查（§3.2）在**同一个 PR**。少了范围检查就删 `DenyAll`，连接对所有设备放行；有了范围检查却漏了 `Remote`，`Check` 对这些动作不做范围判定。`DenyAll` 有两个使用方，要一起换。
- 到这个 PR 合并时，协议层的收紧（第 9、10、11 项，以及 #103 已在 master 时的 W3–W5）必须已经在 master 上或就在这个 PR 里。它们顶替的是 `DenyAll` 原来「没接授权就连不出去」的作用，晚一步合并，中间这段就只剩约定。

**#103 与 PR-A 的先后**

- **#103 先合并（预期）**：它照现在的写法用 `DenyAll`，生产路径连不出去，不构成空窗。A1 在它之后开，一并改 `kerb.Config.KDCs` 牵动的 `winrm` 调用点（§10）；W1–W9 全部进 PR-A2。#103 评审里已经指出的两点（`Addr` 为空时协议层自行解析、`Probe` 不用固定地址）建议在 #103 里先按现有的字符串地址修掉——`Addr` 必填、`Probe` 各阶段用同一个地址——这样 PR-A2 对 `winrm` 的 HTTPS 一侧只剩类型替换；HTTP 模式的 IP 字面量与代理拒绝若能在 #103 里先做，PR-A2 只需补名单与单测。
- **PR-A 先合并（备用）**：A1 不需要碰 `winrm`。W1–W9 作为 #103 的评审意见，#103 rebase 后直接按对齐后的接口实现：不引入 `DeviceAuthorizer` 与那两个码，`winrm` 一进主干就受 `archtest` 约束（含第三方库的按符号名单），会话池建在 PR-A2 留下的那份上（PR-A2 在 `internal/service/remote` 建最小的池：键、`lease`、`RevokeAssets`、`CountByAssets`、清扫；#103 加 WinRM、状态事件与 IPC），不引入 `Touch`。
- #25 若在 #26 之前合并，同样照现状用 `DenyAll`，届时一并替换。

### 10.2 与其它并行工作的衔接

- **#25**：注册 `asset.probe` 时置 `Remote: true`；调度器先 `PartitionInScope` 再逐台 `Check`；探测链的 DNS 阶段就是 `AuthorizeDial`（探测代码自己不解析），TCP 与握手阶段经 `netprobe.ConnectAddr` 只探测通过的地址。漏了其中任何一步，探测发不出包（§3.5）。探测连通后经 `asset` 服务的入口回填目录设备的 IP，来源记为 `probe`（§2.6）；手工设备不回填。
- **#27**：见 §10.1 的 W1–W9。
- **#29**：每个 `RemoteService` 方法在 9.1 的表驱动 IPC 测试里有一行；入参只有资产 ID。终端打开期间用 `Hold` 占住会话。
- **#30**：台账页的列、视图、批量条与详情卡片接入 PR-A 的 IPC 与 PR-B 的组件。
- **P6（MCP）**：MCP 拒绝清单加入 `asset.deauthorize`；#26 不涉及。
- 迁移编号：谁后合并谁顺延。
