# DESIGN.md：改界面的入口

改界面前先读这一份。它只写三件事：设计令牌去哪查、代码里有哪些可复用组件、已知的重复与不一致。

令牌的取值与设计意图不在这里重复：取值在 `frontend/src/styles/tokens.css`，说明在 [docs/design/DESIGN-SYSTEM.md](docs/design/DESIGN-SYSTEM.md)，页面设计在 [docs/design/UI-DESIGN.md](docs/design/UI-DESIGN.md)。代码与设计稿不一致时，以设计稿为目标，并把差异记进 §4。

文中路径省略前缀 `frontend/src/`，位置写成「文件 + 符号名」。

## 1. 改界面时的做法

1. 先在 §3 找现成组件。有就用；缺一个变体就给组件加变体，不要在页面里再拼一套类名。
2. 颜色只用语义类（`bg-card`、`text-danger` 等）。组件与页面里写十六进制、`rgb()`、Tailwind 调色板色（`bg-red-500`）、`-white`/`-black` 会被 ESLint 拒绝（`frontend/eslint.config.js` 的 `COLOR_RULES`）。
3. 字号、圆角、阴影只用 DESIGN-SYSTEM.md 列出的档位，不写 `text-[11px]` 这类任意值。
4. 确实需要新令牌或新组件时：令牌加在 `styles/tokens.css`（深浅色各一份）并在 `styles/theme.css` 映射，组件放 `components/`，同一个 PR 里更新本文。
5. 动到 §4 列出的位置时，顺手按该条的方向收敛；不要照抄 §4 里的旧写法。

## 2. 设计令牌

### 2.1 去哪查

| 要查什么 | 取值在哪 | 说明在哪 |
|---|---|---|
| 颜色：基础、扩展、状态、终端、图表 | `styles/tokens.css` 的 `:root`（浅色）与 `.dark`（深色） | DESIGN-SYSTEM.md §2 |
| 字体、字号与行高 | 字体栈在 `styles/tokens.css`；字号在 `styles/theme.css` 的 `@theme inline`（`--text-*`） | §3 |
| 间距、控件尺寸、圆角 | 间距用 Tailwind 默认刻度（1 刻度 = 3.25px）；侧栏、顶栏、对话框宽度是 `styles/tokens.css` 里的固定 px 令牌；圆角是 `--radius` 与 `@theme inline` 的 `--radius-*` | §4 |
| 阴影 | `styles/tokens.css` 的 `--elevation-*` | §5 |
| 图标 | `lucide-react` | §6 |
| 焦点环、禁用态、滚动条、减少动效 | `styles/theme.css` 的 `@layer base` | §8「交互状态的统一规则」 |

### 2.2 规范里没写、只在代码里的事

- **变量名到工具类**：`--x` 对应 `bg-x`、`text-x`、`border-x`，映射在 `styles/theme.css` 的 `@theme inline`。名字不同的只有这几个：`--surface-sunken` 的类是 `sunken`，`--term-background` 的类是 `term`，`--elevation-*` 的类是 `shadow-xs`、`shadow-popover`、`shadow-dialog`，`--font-family-*` 的类是 `font-sans`、`font-mono`。
- **前端多出来的令牌**：`--primary-hover`、`--destructive-hover`（按钮悬停底色）只在 `styles/tokens.css` 里，设计稿的 `design/mockups/assets/tokens.css` 与 DESIGN-SYSTEM.md 都没有（§4-A3）。
- **只作底色的令牌**：`primary`、`destructive` 不能当文字或边框色，文字用 `link`、`danger`（`styles/tokens.css` 里这两个变量的注释）。
- **没有映射成工具类的变量**：`--term-black`、`--term-white`、`--term-cursor`（终端直接读这些变量交给 xterm.js，见 `lib/terminalSession.ts` 的 `THEME_TOKENS`，不补映射），以及 `--titlebar-height`、`--sidebar-width`、`--statusbar-height`、`--dialog-width`（用 Tailwind 的变量写法，如 `w-(--sidebar-width)`）。
- **变体**：`dark:`、`mac:`、`win:`、`ro:`（只读模式）定义在 `styles/theme.css` 开头的 `@custom-variant`。
- **自动检查只管颜色**：ESLint 的 `COLOR_RULES` 禁止写死颜色；`styles/tokens.test.ts` 检查对比度、映射是否都有定义、深色是否覆盖全部语义色。尺寸、间距、组件复用没有检查。
- **间距刻度不是 4px**：根字号是 13px（`styles/theme.css` 的 `html` 规则），Tailwind 的间距基数是 `0.25rem` 且没有被覆盖，所以 1 个刻度是 3.25px。字号与圆角按 px 定义，不受影响。这是负责人确认的现状（#104），不改 `--spacing`，也不改根字号：新代码照常使用刻度，不要用任意值去「补」这个差；需要与刻度无关的结构尺寸时用 `styles/tokens.css` 的固定 px 令牌。

### 2.3 已定义、还没有人用

`sunken`、`chart-*`、`term-border`、`term-muted`、`term-selection`、`term-red` 到 `term-cyan` 这些颜色类（终端的 ANSI 色由 xterm 直接读变量，见 §2.2；`bg-term` 与 `text-term-foreground` 已在终端里使用）、`shadow-popover`、`text-2xs`、`text-2xl`、`.selectable`，以及 `mac:`、`win:`、`ro:` 三个变体。`border-strong` 只用在全局滚动条上。它们多数在等图表、表格这些功能落地；需要时直接用，不要另起一个名字。下面的命令没有输出，就说明仍然没人用：

```sh
grep -rnE 'bg-sunken|-chart-[1-5]|(bg|text|border)-term-(border|muted|selection|red|green|yellow|blue|magenta|cyan)|shadow-popover|text-2x[sl]|selectable|[" `](mac|win|ro):' \
  frontend/src/pages frontend/src/components
```

## 3. 可复用组件

### 3.1 基础组件 `components/ui/`

| 组件 | 位置 | 用途 | 何时用 |
|---|---|---|---|
| `Button` | `components/ui/button.tsx` | 按钮。`variant`：`default`（主操作）、`outline`、`secondary`、`ghost`、`link`、`destructive`、`destructive-outline`；`size`：`default`、`sm`、`lg`、`icon`。内部图标尺寸自动设置 | 一切可点击的操作。一个视图只放一个 `default`；`destructive` 只放在确认对话框里，列表上的危险入口用 `destructive-outline` 或 `outline` |
| `Badge` | `components/ui/badge.tsx` | 状态徽标。`variant`：`secondary`（默认，中性）、`default`、`outline`、`success`、`warning`、`destructive`、`info`、`agent`。内部图标尺寸自动设置 | 表达状态或分类。状态不能只靠颜色，要带图标或文字 |
| `Card`、`CardHeader`、`CardTitle`、`CardDescription`、`CardContent` | `components/ui/card.tsx` | 带边框的面板，可选带分隔线的标题区 | 页面里成组的内容。需要带边框的区块时用它，不要手写 `rounded-* border p-*` |
| `Dialog`、`DialogContent`、`DialogHeader`、`DialogTitle`、`DialogDescription`、`DialogBody`、`DialogFooter`、`DialogClose` | `components/ui/dialog.tsx` | 模态对话框（Radix，带焦点圈定与 Esc 关闭） | 表单、预览等需要打断当前页面的交互 |
| `AlertDialog`、`AlertDialogContent`、`AlertDialogTitle`、`AlertDialogDescription`、`AlertDialogCancel`、`AlertDialogAction` | `components/ui/dialog.tsx` | 必须明确答复的确认框，点遮罩不关闭 | 页面内的防误触确认，初始焦点放「取消」。真正的高风险确认由 Go 侧原生确认框完成，不在页面里做 |
| `Field` | `components/ui/field.tsx` | 表单项外壳：标签、控件、提示文字 | 每个带标签的输入都包一层，不要手写 `<label>` |
| `TextInput`、`TextArea`、`Select`、`Check` | `components/ui/field.tsx` | 单行输入、多行输入（等宽）、原生下拉、复选框，共用一套边框与焦点样式（常量 `control`） | 所有表单控件。高度统一，不要逐处改高度 |

合并类名用 `lib/utils.ts` 的 `cn()`。

### 3.2 通用组件 `components/`

| 组件 | 位置 | 用途 | 何时用 |
|---|---|---|---|
| `Notice` | `components/Notice.tsx` | 提示条，`tone` 为 `info` 或 `warning` | 页面或对话框里的说明与警告。目前没有成功、危险、代理三种语气（§4-C2） |
| `ErrorState` | `components/ErrorState.tsx` | 把 `AppError` 渲染成可读错误：本地化文案、提示、错误码与阶段 | 任何后端调用失败的展示。不要自己拼错误文本 |
| `NoRuntime` | `components/NoRuntime.tsx` | 没有 Go 运行时时的整页错误态 | 只由 `AppShell` 使用 |
| `PlaceholderPage` | `pages/PlaceholderPage.tsx` | 尚未实现的页面占位 | 路由先行、页面未做时 |
| `VirtualList` | `components/VirtualList.tsx` | 固定行高的虚拟滚动列表。`listRole`、`itemRole` 默认 `list`、`listitem`；表格传 `rowgroup`、`none`，行元素由调用方自己标 `role="row"` | 可能上千行的列表与树（LDAP 树、搜索结果）；需要 ARIA 表格语义的清单（进程、服务） |
| `TerminalView` | `components/TerminalView.tsx` | 远程终端的容器：固定高度 `h-80`、黑底（`bg-term`），把会话的 xterm 挂到自己的 `div` 上。卸载只摘下 DOM，不关闭远端会话；关闭由页面的会话注册表负责 | 显示一个远程终端标签时。不要直接 `new Terminal()`：OSC、链接与 WebGL 的约束都在 `lib/terminalSession.ts` 里 |
| `StageList` | `components/StageList.tsx` | 分阶段结果列表（成功、失败、跳过） | 连接测试这类分步诊断 |
| `DeleteButton` | `components/DeleteButton.tsx` | 删除按钮加页面内确认 | 删除本地配置项（域、凭据）。目录对象的删除走 `ActionDialog` |
| `PinPanel`、`PinMismatchCard`、`PinFromDiagnostics` | `components/PinPanel.tsx` | 证书固定的查看、不匹配处理、从诊断结果固定 | 仅域连接相关页面 |
| `TrustPanel` | `components/TrustPanel.tsx` | 可折叠的域信任关系表 | 仅域连接相关页面 |
| `ScopePlanDialog` | `components/ScopePlanDialog.tsx` | 可复用的授权/撤销影响清单与确认框：放宽方向展示完整清单与摘要后交由 Go 原生确认框；收紧方向走 `AlertDialog` 页内确认并展示将断开的会话数；支持 `asset.scope_stale` 重新预览 | 设置「项目与范围」、远程管理页与资产台账（#30）的范围/授权变更 |
| `AddScopeRuleDialog` | `components/AddScopeRuleDialog.tsx` | 新增范围规则表单（OU / 主机名 / IP/CIDR）与实时影响预览；只读下自动限制为排除规则 | 设置「项目与范围」 |
| `ExplicitAssetsDialog` | `components/ExplicitAssetsDialog.tsx` | 按资产显式授权/排除列表及单台授权/撤销入口 | 设置「项目与范围」 |
| `DeviceConnDialog` | `components/DeviceConnDialog.tsx` | 设备远程连接配置（SSH / WinRM 协议、端口、HTTPS、认证、CA、默认凭据），不含主机地址与确认凭证 | 远程管理页与资产详情（#30） |
| `AssetStatus`（`OnlineStatusDot`、`DirectoryStatusBadge`、`AuthorizationBadge`、`RemoteSessionStateBadge`） | `components/AssetStatus.tsx` | 资产在线三态点（实心绿/实心灰/空心点）、目录对象状态、授权状态与远程会话 8 状态机徽标 | 计算机台账、计算机详情、远程管理页（#30） |
| `RemoteWorkspace`、`DeviceSysInfoGrid` | `components/RemoteWorkspace.tsx` | 可复用的远程工作区（SSH 多标签交互终端、命令执行与内存历史、WinRM 系统信息），未授权设备禁用并关联原因 | 远程管理页与计算机详情 Terminal Tab（#30） |
| `InventoryPanel` | `components/InventoryPanel.tsx` | 进程与服务 Tab 共用的清单骨架：工具栏（搜索、刷新、可选定时刷新）、可排序的 ARIA 表格（表头固定，行由 `VirtualList` 虚拟化）、门禁提示（未授权、未配置、协议不支持、缺凭据）、写操作结果提示（已完成、已取消、结果未知、审计不完整） | 计算机详情的远程清单类 Tab。新增同类 Tab 时复用，不另写表格 |
| `ProcessesPanel`、`ServicesPanel` | `components/ProcessesPanel.tsx`、`components/ServicesPanel.tsx` | 进程与服务 Tab 的内容。写操作只把参数交给后端，原生确认框由 Go 侧弹出；服务的启动类型先在页内对话框选择 | 仅计算机详情的 Processes、Services Tab（#31） |
| `RemoteCredentialBar` | `components/RemoteCredentialBar.tsx` | 远程凭据选择与连接配置入口，终端、进程、服务三个 Tab 共用，位于 Tab 内容之上 | 计算机详情的远程类 Tab（#31） |

### 3.3 布局 `components/layout/`

| 组件 | 位置 | 用途 |
|---|---|---|
| `AppShell` | `components/layout/AppShell.tsx` | 整体框架：侧栏、顶栏、内容区（内容区自带 `p-4` 并负责滚动） |
| `Sidebar` | `components/layout/Sidebar.tsx` | 导航，条目来自 `lib/nav.ts` 的 `NAV_ITEMS`；新增页面改那里，不改侧栏 |
| `Topbar` | `components/layout/Topbar.tsx` | 顶栏：后端状态、读写模式徽标、主题切换 |

### 3.4 已被复用、但还放在页面目录下的

写新功能时优先用它们，而不是再抄一份；上提到 `components/` 见 §4-C5。

| 组件 | 位置 | 用途 |
|---|---|---|
| `ActionDialog` | `pages/objects/dialogs.tsx` | 写操作对话框外壳：标题、目标 DN、表单、取消确认后的提示、错误、取消与提交按钮 |
| `ParentPicker` | `pages/objects/dialogs.tsx` | 选择上级容器（OU） |
| `PickDialog` | `pages/objects/dialogs.tsx` | 搜索并选择目录对象（如加组成员） |

## 4. 清理清单：重复与不一致

本文只记录，不改代码。处理时每条单独开 issue，解决后从这里删掉。能用检索复查的条目附了命令，都在 `frontend/src` 下运行：

```sh
X='--include=*.tsx --exclude=*.test.tsx'
grep -rnE '(text|border)-(primary|destructive)([" `/]|$)' pages components $X | grep -v components/ui/   # B1 底色令牌当文字或边框色
grep -rnE 'text-\[[0-9.]+(px|rem)\]' pages components $X                        # B2 任意字号
grep -rnE '<h1' pages components $X                                             # B3 页面标题字号
grep -rnE '[" `]rounded[" `]' pages components $X                               # B4 不带后缀的 rounded
grep -rnE '(bg|border|text)-[a-z-]+/[0-9]+' pages components $X                 # B6 带透明度的颜色
grep -rnE '[" ]h-8[" ]' pages $X                                                # B7 逐处改控件高度
grep -rnE '<table|role="dialog"' pages components $X                            # C1 手写表格，C3 手写模态框
grep -rnE '(warning|success|danger|info)-subtle' pages $X                       # C2 手写提示条
grep -rnE '<button|<label' pages components $X | grep -v components/ui/         # C10 原生按钮与标签
```

### A. 影响全局，先定方向

1. **（已定）间距刻度保持 3.25px。** 负责人决定保留 13px 根字号下的刻度（与设计稿 mockup 实际渲染一致），文档数字已改成实际值（DESIGN-SYSTEM.md §4）；侧栏 224px、顶栏 40px、对话框 520px 用固定 px 令牌（`Sidebar`、`Topbar`、`ui/dialog.tsx` 引用 `--sidebar-width`、`--titlebar-height`、`--dialog-width`）。写成 rem 的任意值与 `max-w-3xl` 到 `max-w-6xl` 仍按 13px 缩放，按实际渲染值取舍。
2. **（已定）窗口尺寸令牌已被使用。** 仍没有引用的是 `--statusbar-height`（还没有状态栏组件）。
3. **`tokens.css` 有两份且已经不同。** DESIGN-SYSTEM.md 开头说唯一来源是 `design/mockups/assets/tokens.css`，而前端用的是 `styles/tokens.css`，后者多了 `--primary-hover`、`--destructive-hover`、`--dialog-width`。需要明确哪一份是源头，并把另一份与文档对齐。

### B. 令牌用法不一致

1. **把底色令牌当文字或边框色。** `pages/LdapExplorer.tsx` 的 `Explorer`（过滤器输入框的 `border-destructive`、其下错误文字的 `text-destructive`）、`components/PinPanel.tsx` 的 `PinMismatchCard`（`border-destructive/50`、`text-destructive`）、`pages/ldap/Tree.tsx` 的 `TreeInner`（「加载更多」按钮的 `text-primary`）。应为 `border-danger`、`text-danger`、`text-link`。
2. **用 `text-[11px]` 而不是同为 11px 的 `text-2xs`。** `pages/ldap/EntryPanel.tsx` 的 `ValueView`、`SecretRow`、`EntryPanel`；`pages/ldap/AclPanel.tsx` 的 `PrincipalView`、`GuidView`、`AceRow`、`AclPanel`；`pages/LdapExplorer.tsx` 的 `Explorer`（结果行）。
3. **页面标题字号两套，且都不是设计稿的 `text-base`。** `text-xl`：`Overview`、`Settings`、`Audit`、`Credentials`、`Domains`、`GroupPolicies`；`text-lg`：`pages/LdapExplorer.tsx` 的 `Explorer`、`pages/objects/ObjectsPage.tsx` 的 `ObjectsView`。二级标题同样不统一：`pages/Settings.tsx` 的 `AccessSection`、`AppearanceSection` 用 `font-medium`，`pages/objects/Detail.tsx` 的 `ObjectDetailPanel` 用 `text-base font-semibold`。
4. **不带后缀的 `rounded`**，不属于设计稿的任何一档圆角。`components/PinPanel.tsx` 的 `PinPanel`、`CertColumn`；`pages/LdapExplorer.tsx` 的 `Explorer`（保存的查询标签）；`pages/ldap/LdifDialogs.tsx` 的 `ImportDialog`、`ImportResult`。
5. **行的悬停与选中各写各的。** 设计稿规定悬停 `accent`、选中 `selection` 加左侧边，只有 `Sidebar` 照做。其余：`pages/objects/ObjectsPage.tsx` 的 `ObjectsView`（悬停与选中都是 `bg-accent`）、`pages/GroupPolicies.tsx` 的 `GpoTable`（都是 `bg-muted/50`）、`pages/LdapExplorer.tsx` 的 `Explorer` 与 `pages/ldap/Tree.tsx` 的 `TreeInner`（悬停 `bg-accent/50`，选中 `bg-accent`）。
6. **带透明度的颜色**（`bg-muted/30`、`bg-muted/50`、`bg-accent/50`、`border-destructive/50`）绕开了令牌的对比度检查。位置见 B1、B5 与 `PinPanel`。表头与内嵌区本该用还没人用的 `sunken`。
7. **控件高度被逐处改写成 `h-8`。** `pages/LdapExplorer.tsx` 的 `Explorer`（域下拉、保存的查询下拉与名称输入框）、`pages/ldap/EntryPanel.tsx` 的 `EntryPanel`（属性搜索框）。

### C. 该用组件却手写，或缺组件

1. **表格全是手写，没有 `Table` 组件，单元格内边距与表头样式各不相同。**

   | 位置 | 单元格内边距 | 表头 |
   |---|---|---|
   | `pages/objects/ObjectsPage.tsx` 的 `ObjectsView` | 表头 `px-2 py-1.5`，数据 `px-2 py-1` | 吸顶，`bg-muted` |
   | `pages/ldap/EntryPanel.tsx` 的 `EntryPanel` | `px-3 py-1.5` | 吸顶，`bg-background`，`text-xs` |
   | `pages/ldap/AclPanel.tsx` 的 `AclPanel`、`AceRow` | `px-3 py-1.5` | `text-xs` |
   | `pages/Audit.tsx` 的 `Audit` | `px-3 py-2` | 下边框 |
   | `pages/Credentials.tsx` 的 `Credentials` | 表头 `pb-2`，数据 `py-2`，无左右内边距 | 无底色无边框 |
   | `pages/GroupPolicies.tsx` 的 `GpoTable` | `py-1 pr-3` | `text-xs` |
   | `components/TrustPanel.tsx` 的 `TrustPanel` | `py-1 pr-3` | `text-xs` |

2. **提示条手写，没用 `Notice`。** `pages/LdapExplorer.tsx` 的 `Explorer`（两条截断提示）；`pages/ldap/LdifDialogs.tsx` 的 `ImportDialog`（风险提示）、`ImportResult`（结果框）、`ExportDialog`（敏感属性说明与成功框）。起因是 `Notice` 只有 `info` 与 `warning`，缺成功语气和紧凑尺寸。
3. **手写模态框。** `pages/objects/Detail.tsx` 的 `CreateOuChild` 用 `<div role="dialog">` 自己画遮罩与面板，没有焦点圈定，也不响应 Esc。应换成 `Dialog` 或 `ActionDialog`。
4. **描边区块手写，没用 `Card`。** `rounded-md border p-3`：`pages/Domains.tsx` 的 `TestPanel`、`DomainForm`，`pages/GroupPolicies.tsx` 的 `GpoDetail`、`TargetTable`，`components/PinPanel.tsx` 的 `PinPanel`。`rounded-lg border`：`pages/LdapExplorer.tsx` 的 `Explorer`（查询区与三栏面板）。`rounded-md border p-2`：`pages/objects/ObjectsPage.tsx` 的 `ObjectsView`、`pages/ldap/EntryEditor.tsx` 的 `WriteDialog`。另外 `pages/Settings.tsx` 的 `AccessSection`、`AppearanceSection` 绕过 `CardContent`，直接给 `Card` 写 `p-4`。
5. **写操作对话框外壳重复。** `ActionDialog` 只服务对象管理页；`pages/ldap/EntryEditor.tsx` 的 `WriteDialog` 与 `pages/ldap/LdifDialogs.tsx` 的 `ImportDialog`、`ExportDialog` 各自重拼了同一套结构。应把 `ActionDialog` 上提到 `components/`。
6. **页面外壳没有组件。** 各页自己写根容器与标题行，最大宽度各不相同：`Overview` 用 `max-w-3xl`，`Credentials` 用 `max-w-4xl`，`Domains` 用 `max-w-5xl`，`GroupPolicies` 用 `max-w-6xl`，`Audit` 不限宽。`pages/LdapExplorer.tsx` 的 `Explorer` 与 `pages/objects/ObjectsPage.tsx` 的 `ObjectsView` 在 `AppShell` 已有的 `p-4` 里又加了一层 `p-4`。
7. **键值对列表各写各的。** `pages/Overview.tsx` 的 `Row`（两端对齐）、`pages/objects/Detail.tsx` 的 `ObjectDetailPanel`（`grid-cols-[8.5rem_1fr]`）、`pages/GroupPolicies.tsx` 的 `GpoDetail`（`grid-cols-[9rem_1fr]`）、`components/PinPanel.tsx` 的 `Fingerprint`。
8. **加载与空状态没有组件。** 「加载中」「无数据」在各页各面板里都写成一行 `text-sm text-muted-foreground`，留白从无到 `p-6` 不等（检索 `common.loading` 可以找到其中的加载态，空状态需要逐页看）。整页空状态的结构在 `NoRuntime` 与 `PlaceholderPage` 里重复。
9. **域选择下拉各写一份，尺寸不同。** `pages/LdapExplorer.tsx` 的 `Explorer`（`h-8 w-56`）、`pages/GroupPolicies.tsx` 的 `GroupPolicies`（默认）、`pages/objects/ObjectsPage.tsx` 的 `ObjectsView`（`w-auto`）。
10. **原生 `<button>` 与 `<label>` 绕过了 `Button` 与 `Field`。** 按钮：`pages/LdapExplorer.tsx` 的 `Explorer`（删除保存的查询、结果行）、`pages/GroupPolicies.tsx` 的 `GpoTable`、`pages/objects/ObjectsPage.tsx` 的 `ObjectsView`（排序表头、对象名）、`pages/ldap/Tree.tsx` 的 `TreeInner`。标签：`pages/LdapExplorer.tsx` 的 `Explorer`（Base DN 与属性列表）。其中树节点与整行按钮是 `Button` 现有变体覆盖不了的，需要先补变体或单独的行组件。
11. **各页各写一份状态徽标映射。** `pages/Audit.tsx` 的 `ResultBadge`、`pages/Domains.tsx` 的 `DomainBadges` 与 `StatusBadge`、`pages/GroupPolicies.tsx` 的 `LinkBadges`、`components/PinPanel.tsx` 的 `ExpiryBadge`。都基于 `Badge`，但状态到语气的对应关系没有统一出处。

### D. 检查的盲区

自动检查只管颜色（§2.2）。任意尺寸、底色令牌误用、带透明度的颜色、手写组件都没有检查，B 与 C 两节的问题因此能进主干。收敛之后值得把上面的检索命令变成规则。

## 5. 维护

- 新增或改动组件、变体时，在同一个 PR 里更新 §3；新增令牌时改 `styles/tokens.css` 与 DESIGN-SYSTEM.md，本文只在 §2.2、§2.3 记代码特有的情况。
- 解决 §4 的某一条后，从清单里删掉它。
- 本文只描述现状，不在这里发明规范；要改规范，先改 `docs/design/` 并在 issue 里讨论。
