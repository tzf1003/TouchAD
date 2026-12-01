# DESIGN.md：界面令牌与可复用组件（代码现状）

改界面前先读这一份。它记录的是**代码里现在有什么**：设计令牌、可复用组件、已知的重复与不一致。设计意图与目标稿在 [docs/design/DESIGN-SYSTEM.md](docs/design/DESIGN-SYSTEM.md) 与 [docs/design/UI-DESIGN.md](docs/design/UI-DESIGN.md)；两者不一致时，以设计稿为目标，并把差异记进本文 §4。

文中路径省略前缀 `frontend/src/`，行号对应提交 `cea9a1a`。

## 1. 改界面时的做法

1. 先在 §3 找现成组件。有就用，缺一个变体就给组件加变体，不要在页面里再拼一套类名。
2. 颜色只用 §2.1 的语义类（`bg-card`、`text-danger` 等）。组件与页面里写十六进制、`rgb()`、Tailwind 调色板色（`bg-red-500`）、`-white`/`-black` 会被 ESLint 拒绝（`frontend/eslint.config.js:25`）。
3. 字号、圆角、阴影只用 §2 列出的档位，不写 `text-[11px]` 这类任意值。
4. 确实需要新令牌或新组件时：令牌加在 `styles/tokens.css`（深浅色各一份）并在 `styles/theme.css` 映射，组件放 `components/`，同一个 PR 里更新本文。
5. 动到 §4 列出的位置时，顺手按该条的方向收敛；不要照抄 §4 里的旧写法。

## 2. 设计令牌

来源只有两个文件：`styles/tokens.css` 定义取值（`:root` 浅色，`.dark` 深色），`styles/theme.css:11-115` 把它们映射成 Tailwind v4 工具类。`styles/tokens.test.ts` 检查对比度、映射完整性与深色覆盖。

### 2.1 颜色

用法是 `bg-*`、`text-*`、`border-*` 加下表的名字。取值列为 浅色 / 深色。

| 名字 | 取值 | 用途 |
|---|---|---|
| `background` / `foreground` | `#f5f6f8` / `#0f1217`；字 `#14181f` / `#e4e7ec` | 应用画布与默认文字 |
| `card` / `card-foreground` | `#ffffff` / `#151920` | 面板、表格、表单、输入框底色 |
| `popover` / `popover-foreground` | `#ffffff` / `#1a1f27` | 对话框、浮层 |
| `primary` / `primary-foreground` / `primary-hover` | `#2a62d8` / `#356cdd`；悬停 `#2658c2` / `#3061c7` | 主按钮底色。**只作底色**，文字用 `link` |
| `secondary` / `secondary-foreground` | `#eceef2` / `#202631` | 次要按钮底色 |
| `muted` / `muted-foreground` | `#eef0f3` / `#1b2029`；字 `#4d5766` / `#9ca6b4` | 弱化底色；次要文字（用得最多的文字色） |
| `subtle-foreground` | `#606a79` / `#86909f` | 第三级文字：占位符、时间戳 |
| `accent` / `accent-foreground` | `#e9ecf1` / `#1f252f` | 悬停底色 |
| `selection` / `selection-border` | `#e3ecfc` / `#172640`；边 `#2a62d8` / `#5b93f5` | 选中行、选中导航项（底色加左侧 2px 边） |
| `destructive` / `destructive-foreground` / `destructive-hover` | `#c8322b` / `#cf3f37` | 危险按钮底色。**只作底色**，文字用 `danger` |
| `border` | `#dde1e7` / `#242b36` | 默认边框（`border` 类不带颜色时就是它） |
| `border-strong` | `#c3cad3` / `#36404d` | 需要在 `muted` 上看得见的分隔线；目前只用于滚动条 |
| `input` | `#7f8897` / `#66707f` | 输入框、下拉、复选框的边框（对比度 ≥3:1） |
| `ring` | `#2a62d8` / `#5b93f5` | 焦点环 |
| `link` | `#2459c9` / `#7eaaf7` | 链接与品牌色文字 |
| `overlay` | `rgb(20 24 31 / 0.4)` / `rgb(4 6 9 / 0.6)` | 对话框遮罩 |
| `sunken` | `#f8f9fb` / `#12161c` | 表头、内嵌区、代码块（变量名 `--surface-sunken`）；**尚无使用** |
| `sidebar` 及 `sidebar-foreground`、`-accent`、`-border` 等 | `#edeff3` / `#0b0e12` | 侧栏与顶栏底色、导航项悬停、框架分隔线 |

状态色每种三个：文字或实心 `X`、浅底 `X-subtle`、边框 `X-border`（`tokens.css:76-94`）。

| 状态 | `X` | `X-subtle` | `X-border` | 含义 |
|---|---|---|---|---|
| `success` | `#167a3a` / `#56b881` | `#e7f4ec` / `#12261c` | `#b5dcc3` / `#1f4733` | 成功、在线 |
| `warning` | `#9c5c00` / `#e0a345` | `#fbf1dd` / `#2a2112` | `#ecd19a` / `#4d3b1b` | 需要注意、写模式 |
| `danger` | `#c8322b` / `#f0736a` | `#fbe9e7` / `#2d1716` | `#f0bcb7` / `#5a2824` | 错误、失败、破坏性 |
| `info` | `#2459c9` / `#7eaaf7` | `#e6eefc` / `#14213a` | `#b9cdf4` / `#233a66` | 中性提示 |
| `agent` | `#6d4ad6` / `#a994f2` | `#eee9fb` / `#211b38` | `#cfc2f3` / `#3a2f66` | AI 代理经 MCP 提出或执行的动作 |
| `neutral` | `#626c7b` / `#8d97a6` | `#eceef2` / `#1d222b` | `#d5dae1` / `#2f3743` | 未知、离线、停用 |

图表色 `chart-1`…`chart-5`（`tokens.css:61-65`）与终端色 `term-*`（`tokens.css:96-110`，不随主题变化）已定义，**尚无使用**，等图表与终端页面落地。

### 2.2 字体与字号

- 界面 `font-sans`：Inter Variable，中文回退系统字体。等宽 `font-mono`：JetBrains Mono Variable（`tokens.css:117-121`）。DN、主机名、SID、过滤器、指纹、错误码等逐字比对的内容用等宽。
- 字重只出现 400、`font-medium`（500）、`font-semibold`（600）。

| 类 | 字号 / 行高 | 代码里的实际用途 |
|---|---|---|
| `text-2xs` | 11 / 16 | 已定义，尚无使用；需要 11px 的 17 处都写成了 `text-[11px]`（§4-B2） |
| `text-xs` | 12 / 16 | 表头、徽标、字段标签、辅助说明（用得最多） |
| `text-sm` | 13 / 20 | **默认**：正文、表格、按钮、输入框 |
| `text-base` | 14 / 20 | 对话框标题、详情面板标题 |
| `text-lg` | 16 / 24 | 部分页面标题、空状态标题（§4-B3） |
| `text-xl` | 20 / 28 | 多数页面标题 |
| `text-2xl` | 24 / 32 | 已定义，尚无使用 |

定义在 `theme.css:91-105`，单位是 px。

### 2.3 间距与尺寸

没有自定义间距令牌，用 Tailwind 默认刻度。代码里出现最多的值，以及它们事实上的用途：

| 刻度 | 常见写法 | 用在哪 |
|---|---|---|
| 1 | `gap-1`、`space-y-1`、`py-1` | 图标与文字之间、标签与控件之间、紧凑表格行 |
| 1.5 | `gap-1.5`、`py-1.5` | 按钮内图标间距、表格行 |
| 2 | `gap-2`、`space-y-2`、`py-2`、`p-2` | 控件之间（最常用）、卡片标题与提示条的上下内边距 |
| 3 | `px-3`、`p-3`、`gap-3`、`space-y-3` | 卡片、提示条、表格单元格的左右内边距；页面内区块间距 |
| 4 | `p-4`、`space-y-4` | 页面边距、对话框内边距、页面大区块之间 |
| 6 | `p-6` | 空状态与占位页的留白 |

控件高度：按钮与输入框 `h-7`（`sm` 为 `h-6`，`lg` 为 `h-8`），徽标 `h-5`，导航项 `h-7`，顶栏 `h-10`，侧栏宽 `w-56`。

> **注意：刻度单位不是 4px。** 根字号被设为 13px（`theme.css:125`），而 Tailwind 的间距基数是 `0.25rem` 且未被覆盖，所以 1 个刻度是 3.25px。`h-7` 是 22.75px 而不是注释里写的 28px，`p-4` 是 13px，`w-56` 是 182px。字号与圆角按 px 定义，不受影响。详见 §4-A1；在它解决之前，新代码照常使用刻度，不要用任意值去「补」这个差。

### 2.4 圆角

基数 `--radius: 6px`（`tokens.css:50`，映射在 `theme.css:107-110`）。

| 类 | 取值 | 用在哪 |
|---|---|---|
| `rounded-sm` | 4px | 徽标 |
| `rounded-md` | 6px | 按钮、输入框、导航项、提示条、小型描边区块 |
| `rounded-lg` | 8px | 卡片、页面里的大面板 |
| `rounded-xl` | 12px | 对话框 |

不带后缀的 `rounded` 不在这套档位里（§4-B4）。

### 2.5 阴影

界面靠边框与底色分层，阴影只给浮起的东西（`tokens.css:112-115`、`theme.css:112-114`）。

| 类 | 用在哪 |
|---|---|
| `shadow-xs` | 输入框与描边按钮的 1px 底边（`components/ui/field.tsx:6`、`components/ui/button.tsx:15`） |
| `shadow-popover` | 菜单、下拉、toast；已定义，尚无使用 |
| `shadow-dialog` | 对话框（`components/ui/dialog.tsx:14`） |

### 2.6 图标与全局基础样式

- 图标库 `lucide-react`。尺寸：按钮内 `size-3.5`（`Button` 自动设置），徽标内 `size-3`（`Badge` 自动设置），独立图标与提示条 `size-4`，空状态 `size-10`。
- 全局基础样式在 `theme.css:117-172`：焦点环（2px `ring`，偏移 1px，仅键盘聚焦时显示）、禁用态 45% 不透明度、细滚动条、`prefers-reduced-motion`。不要在组件里重写这些。
- 变体：`dark:`、`mac:`、`win:`、`ro:`（只读模式）定义在 `theme.css:6-9`；后三个尚无使用。
- `.selectable`（允许选中复制，`theme.css:160`）已定义，尚无使用。

## 3. 可复用组件

### 3.1 基础组件 `components/ui/`

| 组件 | 位置 | 用途 | 何时用 |
|---|---|---|---|
| `Button` | `components/ui/button.tsx:35` | 按钮。`variant`：`default`（主操作）、`outline`、`secondary`、`ghost`、`link`、`destructive`、`destructive-outline`；`size`：`default`、`sm`、`lg`、`icon` | 一切可点击的操作。一个视图只放一个 `default`；`destructive` 只放在确认对话框里，列表上的危险入口用 `destructive-outline` 或 `outline` |
| `Badge` | `components/ui/badge.tsx:22` | 状态徽标。`variant`：`secondary`（默认，中性）、`default`、`outline`、`success`、`warning`、`destructive`、`info`、`agent` | 表达状态或分类。状态不能只靠颜色，要带图标或文字 |
| `Card`、`CardHeader`、`CardTitle`、`CardDescription`、`CardContent` | `components/ui/card.tsx` | 带边框的面板，可选带分隔线的标题区 | 页面里成组的内容。需要带边框的区块时用它，不要手写 `rounded-* border p-*` |
| `Dialog` 系列（`DialogContent`、`DialogHeader`、`DialogTitle`、`DialogDescription`、`DialogBody`、`DialogFooter`、`DialogClose`） | `components/ui/dialog.tsx` | 模态对话框（Radix，带焦点圈定与 Esc 关闭） | 表单、预览等需要打断当前页面的交互 |
| `AlertDialog` 系列（`AlertDialogContent`、`AlertDialogTitle`、`AlertDialogDescription`、`AlertDialogCancel`、`AlertDialogAction`） | `components/ui/dialog.tsx:42` | 必须明确答复的确认框，点遮罩不关闭 | 页面内的防误触确认，初始焦点放「取消」。真正的高风险确认由 Go 侧原生确认框完成，不在页面里做 |
| `Field` | `components/ui/field.tsx:9` | 表单项外壳：标签、控件、提示文字 | 每个带标签的输入都包一层，不要手写 `<label>` |
| `TextInput`、`TextArea`、`Select`、`Check` | `components/ui/field.tsx:21-33` | 单行输入、多行输入（等宽）、原生下拉、复选框，共用一套边框与焦点样式 | 所有表单控件。高度统一 `h-7`，不要逐处改高度 |

合并类名用 `cn()`（`lib/utils.ts`）。

### 3.2 通用组件 `components/`

| 组件 | 位置 | 用途 | 何时用 |
|---|---|---|---|
| `Notice` | `components/Notice.tsx:6` | 提示条，`tone` 为 `info` 或 `warning` | 页面或对话框里的说明与警告。目前没有成功、危险、代理三种语气（§4-C2） |
| `ErrorState` | `components/ErrorState.tsx:6` | 把 `AppError` 渲染成可读错误：本地化文案、提示、错误码与阶段 | 任何后端调用失败的展示。不要自己拼错误文本 |
| `NoRuntime` | `components/NoRuntime.tsx:5` | 没有 Go 运行时时的整页错误态 | 只由 `AppShell` 使用 |
| `PlaceholderPage` | `pages/PlaceholderPage.tsx:7` | 尚未实现的页面占位 | 路由先行、页面未做时 |
| `VirtualList` | `components/VirtualList.tsx:7` | 固定行高的虚拟滚动列表 | 可能上千行的列表与树（LDAP 树、搜索结果） |
| `StageList` | `components/StageList.tsx:8` | 分阶段结果列表（成功、失败、跳过） | 连接测试这类分步诊断 |
| `DeleteButton` | `components/DeleteButton.tsx:20` | 删除按钮加页面内确认 | 删除本地配置项（域、凭据）。目录对象的删除走 `ActionDialog` |
| `PinPanel`、`PinMismatchCard`、`PinFromDiagnostics` | `components/PinPanel.tsx:39,151,198` | 证书固定的查看、不匹配处理、从诊断结果固定 | 仅域连接相关页面 |
| `TrustPanel` | `components/TrustPanel.tsx:28` | 可折叠的域信任关系表 | 仅域连接相关页面 |

### 3.3 布局 `components/layout/`

| 组件 | 位置 | 用途 |
|---|---|---|
| `AppShell` | `components/layout/AppShell.tsx:7` | 整体框架：侧栏、顶栏、内容区（内容区自带 `p-4` 并负责滚动） |
| `Sidebar` | `components/layout/Sidebar.tsx:6` | 导航，条目来自 `lib/nav.ts` 的 `NAV_ITEMS`；新增页面改那里，不改侧栏 |
| `Topbar` | `components/layout/Topbar.tsx:67` | 顶栏：后端状态、读写模式徽标、主题切换 |

### 3.4 已被复用、但还放在页面目录下的

这些是事实上的共用件，写新功能时优先用，而不是再抄一份；上提到 `components/` 见 §4-C5。

| 组件 | 位置 | 用途 |
|---|---|---|
| `ActionDialog` | `pages/objects/dialogs.tsx:37` | 写操作对话框外壳：标题、目标 DN、表单、取消确认后的提示、错误、取消与提交按钮 |
| `ParentPicker` | `pages/objects/dialogs.tsx:112` | 选择上级容器（OU） |
| `PickDialog` | `pages/objects/dialogs.tsx:375` | 搜索并选择目录对象（如加组成员） |

## 4. 清理清单：重复与不一致

本文只记录，不改代码。每条处理时单独开 issue。

### A. 影响全局，先定方向

1. **间距刻度是 3.25px，与设计稿和注释里的 4px 不符。** 原因见 §2.3。结果：按钮与输入框 22.75px（稿 28px）、徽标 16.25px（稿 20px）、顶栏 32.5px（稿 40px）、侧栏 182px（稿 224px）、`size-4` 图标 13px（稿 16px）、对话框 `max-w-md` 364px（稿 520px）。数值由构建产物算出（`--spacing:.25rem` 与 `html{font-size:13px}`），未在运行窗口里量过。需要负责人决定：在 `theme.css` 里把 `--spacing` 固定为 `4px`（同时处理 `max-w-*` 等同样按 rem 计算的类），还是接受现状并改掉注释与设计稿数字。
2. **窗口尺寸令牌没有被使用。** `--titlebar-height`、`--sidebar-width`、`--statusbar-height`（`tokens.css:123-126`）没有任何引用；侧栏与顶栏写的是 `w-56`、`h-10`。

### B. 令牌用法不一致

1. **把底色令牌当文字或边框色。** `tokens.css:35,44` 明确说 `primary`、`destructive` 只作底色。违反处：`pages/LdapExplorer.tsx:231`（`border-destructive`）、`:241`（`text-destructive`）、`components/PinPanel.tsx:177-178`、`pages/ldap/Tree.tsx:194`（`text-primary`）。应为 `border-danger`、`text-danger`、`text-link`。
2. **`text-[11px]` 17 处，而 `text-2xs` 就是 11px。** `pages/ldap/EntryPanel.tsx`（8 处）、`pages/ldap/AclPanel.tsx`（8 处）、`pages/LdapExplorer.tsx:331`。
3. **页面标题字号两套。** `text-xl`：概览、设置、审计、凭据、域、组策略；`text-lg`：`pages/LdapExplorer.tsx:175`、`pages/objects/ObjectsPage.tsx:126`。设计稿写的是 `text-base`。二级标题同样不统一（`pages/Settings.tsx:42` 用 `font-medium`，`pages/objects/Detail.tsx:77` 用 `text-base font-semibold`）。
4. **不带后缀的 `rounded` 5 处**（`components/PinPanel.tsx:107,132`、`pages/LdapExplorer.tsx:269`、`pages/ldap/LdifDialogs.tsx:198,253`），不属于 §2.4 的任何一档。
5. **行的悬停与选中有四种写法。** 设计稿规定悬停 `accent`、选中 `selection` 加左侧边，只有侧栏照做。其余：`pages/objects/ObjectsPage.tsx:220`（悬停与选中都是 `bg-accent`）、`pages/GroupPolicies.tsx:91`（`bg-muted/50`）、`pages/LdapExplorer.tsx:326` 与 `pages/ldap/Tree.tsx:205`（悬停 `bg-accent/50`，选中 `bg-accent`）。
6. **带透明度的颜色**（`bg-muted/30`、`bg-muted/50`、`bg-accent/50`、`border-destructive/50`）绕开了令牌的对比度检查；表头与内嵌区本该用尚无人用的 `sunken`。
7. **控件高度被逐处改写。** `h-8` 覆盖了统一的 `h-7`：`pages/LdapExplorer.tsx:176,256,264`、`pages/ldap/EntryPanel.tsx:170`。

### C. 该用组件却手写，或缺组件

1. **表格 7 处全是手写，没有 `Table` 组件。** 单元格内边距有四种（`px-2 py-1`、`px-3 py-1.5`、`px-3 py-2`、`py-1 pr-3`），表头底色三种（`bg-muted`、`bg-background`、无）。位置：`pages/objects/ObjectsPage.tsx:205`、`pages/ldap/EntryPanel.tsx:184`、`pages/ldap/AclPanel.tsx:121`、`pages/Audit.tsx:161`、`pages/Credentials.tsx:110`、`pages/GroupPolicies.tsx:79`、`components/TrustPanel.tsx:54`。
2. **提示条手写 6 处，没用 `Notice`。** `pages/LdapExplorer.tsx:301-302`、`pages/ldap/LdifDialogs.tsx:166,247,350,353`。起因是 `Notice` 只有 `info` 与 `warning`，缺成功语气和紧凑尺寸。
3. **手写模态框。** `pages/objects/Detail.tsx:204-205` 的 `CreateOuChild` 用 `<div role="dialog">` 自己画遮罩与面板，没有焦点圈定，也不响应 Esc。应换成 `Dialog` 或 `ActionDialog`。
4. **描边区块手写，没用 `Card`。** `rounded-md border p-3`（`pages/Domains.tsx:72,225`、`pages/GroupPolicies.tsx:40,119`、`components/PinPanel.tsx:74`）、`rounded-lg border`（`pages/LdapExplorer.tsx:205,281,285,353`）、`rounded-md border p-2`（`pages/objects/ObjectsPage.tsx:194`、`pages/ldap/EntryEditor.tsx:178`）。`Card` 目前只有 5 个文件在用，且 `pages/Settings.tsx:41,117` 绕过了 `CardContent` 直接写 `p-4`。
5. **写操作对话框外壳重复。** `ActionDialog` 只服务对象管理页；`pages/ldap/EntryEditor.tsx:70` 的 `WriteDialog` 与 `pages/ldap/LdifDialogs.tsx:45,286` 的导入导出对话框各自重拼了同一套结构。应把 `ActionDialog` 上提到 `components/`。
6. **页面外壳没有组件。** 各页自己写根容器与标题行：最大宽度有 `max-w-3xl`、`4xl`、`5xl`、`6xl` 与不限宽五种；`pages/LdapExplorer.tsx:173` 与 `pages/objects/ObjectsPage.tsx:124` 在 `AppShell` 已有的 `p-4` 里又加了一层 `p-4`。
7. **键值对列表三种写法。** `pages/Overview.tsx:10`（两端对齐）、`pages/objects/Detail.tsx:65`（`grid-cols-[8.5rem_1fr]`）、`pages/GroupPolicies.tsx:34`（`grid-cols-[9rem_1fr]`），另有 `components/PinPanel.tsx:22` 的 `Fingerprint`。
8. **加载与空状态没有组件。** `text-sm text-muted-foreground` 的「加载中」「无数据」约 17 处，留白从无到 `p-6` 不等。整页空状态的结构在 `components/NoRuntime.tsx` 与 `pages/PlaceholderPage.tsx` 里重复。
9. **域选择下拉重复 3 处且尺寸不同。** `pages/LdapExplorer.tsx:176`（`h-8 w-56`）、`pages/GroupPolicies.tsx:165`（默认）、`pages/objects/ObjectsPage.tsx:128`（`w-auto`）。
10. **原生 `<button>` 与 `<label>` 绕过了 `Button` 与 `Field`。** 按钮：`pages/LdapExplorer.tsx:271,323`、`pages/GroupPolicies.tsx:93`、`pages/objects/ObjectsPage.tsx:210,224`、`pages/ldap/Tree.tsx:194,206,209`；标签：`pages/LdapExplorer.tsx:207,218`。其中树节点与整行按钮是 `Button` 现有变体覆盖不了的，需要先补变体或单独的行组件。
11. **各页各写一份状态徽标映射。** `pages/Audit.tsx:60`（`ResultBadge`）、`pages/Domains.tsx:55,258`、`pages/GroupPolicies.tsx:20`、`components/PinPanel.tsx:31`。都基于 `Badge`，但状态到语气的对应关系没有统一出处。

### D. 检查的盲区

ESLint 与 `tokens.test.ts` 只管颜色。任意尺寸（`text-[11px]`、`w-[28rem]`）、底色令牌误用、带透明度的颜色、手写组件都没有检查，B 与 C 两节的问题因此能进主干。收敛之后值得补规则。

## 5. 维护

- 新增或改动令牌、组件、变体时，在同一个 PR 里更新 §2 或 §3。
- 解决 §4 的某一条后，从清单里删掉它。
- 本文只描述现状，不在这里发明规范；要改规范，先改 `docs/design/` 并在 issue 里讨论。
