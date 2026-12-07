# TouchAD 设计系统 v1

本文定义 TouchAD 桌面端的视觉与组件规范，并给出可直接接入 Tailwind + shadcn/ui 的 token。

- Token 的唯一来源是 [`design/mockups/assets/tokens.css`](../../design/mockups/assets/tokens.css)。本文中的数值与该文件一致；两者不一致时以文件为准。
- 组件样式的参考实现在 [`design/mockups/assets/src.css`](../../design/mockups/assets/src.css)（Tailwind v4，`@layer components`）。
- 各屏的用法见 [`UI-DESIGN.md`](./UI-DESIGN.md)，成品截图在 [`design/screenshots/`](../../design/screenshots/)。

## 1. 设计原则

1. **密度优先。** 用户是运维和演练人员，一屏要能看到几十行对象。正文 13px，行高约 23 到 26px，间距刻度为 3.25px（见 §4）。
2. **颜色只表达状态。** 界面主体是中性灰阶加一个品牌蓝。绿、琥珀、红、紫只用于状态和来源，不用于装饰。没有渐变、发光和插画。
3. **状态不只靠颜色。** 每个状态色都配图标或文字。圆点有实心（观测到）和空心（仅目录记录）之分。
4. **区分“目录里写的”和“实际看到的”。** 目录数据和探测数据在表头、卡片、状态点上始终分开呈现。
5. **写操作可见、可控、可追溯。** 只读是默认；风险等级、作用范围、审批状态在动手之前就显示出来。
6. **像桌面程序。** 默认不可选中文本（数据区除外）、默认箭头光标、固定标题栏和状态栏、面板内滚动而不是整页滚动。

## 2. 颜色

### 2.1 基础 token（shadcn/ui 命名）

| Token | 浅色 | 深色 | 用途 |
|---|---|---|---|
| `--background` | `#f5f6f8` | `#0f1217` | 应用画布，卡片之下 |
| `--foreground` | `#14181f` | `#e4e7ec` | 主要文字 |
| `--card` | `#ffffff` | `#151920` | 面板、表格、表单 |
| `--popover` | `#ffffff` | `#1a1f27` | 菜单、对话框、抽屉 |
| `--primary` | `#2a62d8` | `#356cdd` | 主操作、选中、焦点。唯一的品牌色 |
| `--primary-foreground` | `#ffffff` | `#ffffff` | 主色上的文字 |
| `--secondary` | `#eceef2` | `#202631` | 次级按钮底色 |
| `--muted` | `#eef0f3` | `#1b2029` | 弱化底色、进度条轨道 |
| `--muted-foreground` | `#4d5766` | `#9ca6b4` | 次要文字 |
| `--accent` | `#e9ecf1` | `#1f252f` | 悬停、激活行底色 |
| `--destructive` | `#c8322b` | `#cf3f37` | 破坏性操作的实心按钮 |
| `--border` | `#dde1e7` | `#242b36` | 默认分隔线 |
| `--input` | `#7f8897` | `#66707f` | 控件边界：输入框、下拉、复选框、单选框的边框，开关关闭时的轨道。对所有承载控件的底色不低于 3:1 |
| `--ring` | `#2a62d8` | `#5b93f5` | 焦点环 |
| `--sidebar` | `#edeff3` | `#0b0e12` | 侧栏、标题栏、状态栏 |
| `--sidebar-foreground` | `#2a313c` | `#b4bcc8` | 侧栏文字 |
| `--sidebar-accent` | `#dee3ea` | `#1a2029` | 侧栏当前项底色 |
| `--sidebar-border` | `#dde1e7` | `#1d232c` | 窗口框架分隔线 |

`--card-foreground`、`--popover-foreground`、`--accent-foreground`、`--secondary-foreground`、`--sidebar-primary*`、`--sidebar-ring` 也都已定义，见 tokens.css。

### 2.2 扩展 token（TouchAD 专用）

| Token | 浅色 | 深色 | 用途 |
|---|---|---|---|
| `--surface-sunken` | `#f8f9fb` | `#12161c` | 表头、内嵌区、代码块 |
| `--border-strong` | `#c3cad3` | `#36404d` | 需要在 `--muted` 上仍可见的分隔线。只做分隔，不做控件边界（控件边界用 `--input`） |
| `--subtle-foreground` | `#606a79` | `#86909f` | 第三级文字：时间戳、单位、占位符 |
| `--link` | `#2459c9` | `#7eaaf7` | 文字链接 |
| `--selection` | `#e3ecfc` | `#172640` | 选中行、选中的树节点 |
| `--selection-border` | `#2a62d8` | `#5b93f5` | 选中行左侧 2px 标记 |
| `--overlay` | `rgb(20 24 31 / 0.4)` | `rgb(4 6 9 / 0.6)` | 对话框遮罩 |

### 2.3 状态色

每种状态有三个 token：`--x`（文字、图标、实心点）、`--x-subtle`（浅底）、`--x-border`（边框）。

| 状态 | 浅色（主 / 底 / 边） | 深色（主 / 底 / 边） | 含义 |
|---|---|---|---|
| `success` | `#167a3a` / `#e7f4ec` / `#b5dcc3` | `#56b881` / `#12261c` / `#1f4733` | 在线、成功、有效、在范围内 |
| `warning` | `#9c5c00` / `#fbf1dd` / `#ecd19a` | `#e0a345` / `#2a2112` / `#4d3b1b` | 待审批、即将过期、写模式已开启、中风险 |
| `danger` | `#c8322b` / `#fbe9e7` / `#f0bcb7` | `#f0736a` / `#2d1716` / `#5a2824` | 失败、被拒绝、高风险、范围之外 |
| `info` | `#2459c9` / `#e6eefc` / `#b9cdf4` | `#7eaaf7` / `#14213a` / `#233a66` | 运行中、提示信息 |
| `agent` | `#6d4ad6` / `#eee9fb` / `#cfc2f3` | `#a994f2` / `#211b38` / `#3a2f66` | **由 AI 代理经 MCP 提议或执行的一切** |
| `neutral` | `#626c7b` / `#eceef2` / `#d5dae1` | `#8d97a6` / `#1d222b` / `#2f3743` | 离线、未知、已停用、只读标识 |

使用规则：

- 紫色 `agent` 只表示“来源是 AI”，不表示任何好坏。它出现在审计日志的操作者、审批列表的提议人、MCP 页面，其他地方不用。
- 状态色不单独出现。徽标里有图标或圆点加文字，表格里有文字。
- 风险等级用徽标表示：Low 用中性描边、Medium 用 `warning`、High 用 `danger`。
- 写模式开启时，标题栏芯片用 `warning`。只读时用 `neutral`，因为只读是正常状态，不该报警。

### 2.4 主机在线状态

这是产品里最容易混淆的一组状态，统一成三种，全局只用这一套画法：

| 状态 | 画法 | 含义 |
|---|---|---|
| Online | 实心绿点 `.dot-success` | 最近一次探测有应答 |
| Offline | 实心灰点 `.dot` | 以前见过，最近一次探测无应答 |
| Directory only | 空心点 `.dot-hollow` | 目录里有账号，TouchAD 从未连上过 |

### 2.5 终端色

终端不随主题切换，始终深色。浅色主题下它是一块深色面板。

| Token | 值 | Token | 值 |
|---|---|---|---|
| `--term-background` | `#0b0d11` | `--term-red` | `#f0736a` |
| `--term-foreground` | `#d5d9e0` | `--term-green` | `#56b881` |
| `--term-muted` | `#7d8796` | `--term-yellow` | `#e0a345` |
| `--term-border` | `#1e242d` | `--term-blue` | `#7eaaf7` |
| `--term-selection` | `#24406f` | `--term-magenta` | `#a994f2` |
| `--term-black` | `#1a1f27` | `--term-cyan` | `#5fb8c9` |
| `--term-cursor` | `#d5d9e0` | `--term-white` | `#d5d9e0` |

接 xterm.js 时把这些值填进 `ITheme`（`background`、`foreground`、`cursor`、`selectionBackground` 和 8 个 ANSI 色）。

### 2.6 图表色

`--chart-1` 到 `--chart-5` 依次为蓝、绿、琥珀、紫、灰。`--chart-1` 浅色与 `--primary` 同值、深色与 `--info` 同值；`--chart-2` 到 `--chart-4` 与 `--success`、`--warning`、`--agent` 同值（浅色、深色都是）；`--chart-5` 是独立的灰，与 `--neutral` 不同。图表规则：一个坐标轴；分段条之间留 2px 间隙；多于一个系列时必须有图例；数值文字用正文色而不是系列色。

### 2.7 对比度

以下是按 WCAG 相对亮度公式对 tokens.css 中的值计算出的对比度。

| 前景 / 背景 | 浅色 | 深色 |
|---|---|---|
| `foreground` / `card` | 17.8 | 14.2 |
| `muted-foreground` / `card` | 7.3 | 7.1 |
| `muted-foreground` / `background` | 6.8 | 7.6 |
| `subtle-foreground` / `card` | 5.5 | 5.5 |
| `subtle-foreground` / 最不利的底色 | 4.6（`selection`） | 4.7（`selection`） |
| `muted-foreground` / 最不利的底色 | 5.7（`sidebar-accent`） | 6.1（`selection`） |
| `input`（控件边界）/ `card` | 3.6 | 3.5 |
| `input`（控件边界）/ 最不利的底色 | 3.0（`selection`） | 3.0（`selection`） |
| `primary-foreground` / `primary` | 5.5 | 4.8 |
| `link` / `card` | 6.3 | 7.5 |
| `success` / `success-subtle` | 4.8 | 6.5 |
| `warning` / `warning-subtle` | 4.8 | 7.2 |
| `danger` / `danger-subtle` | 4.5 | 5.9 |
| `info` / `info-subtle` | 5.4 | 6.9 |
| `agent` / `agent-subtle` | 4.9 | 6.4 |
| `neutral` / `neutral-subtle` | 4.6 | 5.4 |
| `term-foreground` / `term-background` | 13.7 | 13.7 |

“最不利的底色”是在 `background`、`card`、`popover`、`muted`、`secondary`、`accent`、`selection`、`sidebar` 这些会承载文字或控件的底色里取最小值。

- **文字**：所有组合不低于 4.5:1。唯一的例外是浅色主题下 `subtle-foreground` 落在 `sidebar-accent`（侧栏当前项和悬停项的底色）上，为 4.25:1。规则是：这个底色上的第三级文字改用 `muted-foreground`（5.7:1）。参考实现里是一条 CSS 规则（`.nav-item:hover`、`.nav-item[aria-current="page"]` 内的 `.text-subtle-foreground`），实现时照做。
- **控件边界**（WCAG 1.4.11）：输入框、下拉、复选框、单选框的边框和开关关闭时的轨道用 `--input`，对所有承载控件的底色不低于 3:1。`sidebar-accent` 上是 2.8:1，那里不放这些控件。
- **分隔线**：`--border`（对卡片 1.3:1）和 `--border-strong`（1.7:1）只用来分隔内容，不承担“这是一个控件”的识别，所以不受 3:1 约束。不要用它们画输入框或复选框的边。

## 3. 字体与字号

| 用途 | 字体栈 |
|---|---|
| 界面 `--font-family-sans`（工具类 `font-sans`） | Inter Variable → 系统字体（`-apple-system`、Segoe UI Variable）→ 中文回退 PingFang SC、Microsoft YaHei UI、Noto Sans CJK SC |
| 等宽 `--font-family-mono`（工具类 `font-mono`） | JetBrains Mono Variable → SF Mono、Cascadia Mono、Consolas |

Inter 与 JetBrains Mono 都是 SIL OFL 1.1 许可，随应用打包（稿子里是 latin 子集的 woff2，共约 100 KB），不依赖网络。中文不打包字体，用系统字体。

字号比桌面 Web 的默认值小一档，`text-sm` 是界面默认：

| Tailwind 类 | 字号 / 行高 | 用途 |
|---|---|---|
| `text-2xs` | 11 / 16 | 状态栏、标签（tag）、分组小标题 |
| `text-xs` | 12 / 16 | 表头、徽标、辅助说明、等宽数据 |
| `text-sm` | 13 / 20 | **默认**：正文、表格、按钮、输入框 |
| `text-base` | 14 / 20 | 页面标题、对话框标题 |
| `text-lg` | 16 / 24 | 对象标题（主机名） |
| `text-xl` | 20 / 28 | 仪表盘大数字 |
| `text-2xl` | 24 / 32 | 少量的首要数字 |

字重只用 400（正文）、500（标签、按钮、表头）、600（标题、强调）。

等宽字体用于一切会被复制、比对或逐字读的内容：DN、主机名、IP、SID、LDAP filter、命令、哈希、任务号。数字列加 `tabular-nums`（`.num`），右对齐。

Inter 开启了 `cv05`、`cv08`、`ss03`、`calt` 这几个 OpenType 特性，让 `l`、`I`、`1` 更容易区分。

### 3.1 两种界面语言

产品提供简体中文和英文界面，默认简体中文（负责人已决定）。稿子是按英文画的，实现时：

- 文案全部走国际化资源，不写死在组件里，包括按钮、表头、徽标、空状态、错误诊断和 `aria-label`。
- 组件不依赖固定的文字宽度。表头、徽标、标题栏芯片、分段控件按两种语言各检查一遍；窄列用 `whitespace-nowrap`，只让一列伸缩并截断。
- 来自目录和主机的原始数据（DN、属性名、事件日志、命令输出、错误码）不翻译，用等宽字体原样显示。
- 中文用系统字体（字体栈里的回退项），字号和行高与英文相同；中文不使用斜体和全大写的小标题（`.overline` 的 `uppercase` 对中文无效，字距在中文下应去掉）。
- 数字、日期和相对时间按界面语言格式化；审计和导出里的时间戳始终用同一种与语言无关的格式。

## 4. 间距、尺寸与圆角

根字号是 13px，Tailwind 的间距基数是 `--spacing: .25rem`，所以**1 个刻度 = 3.25px**（设计稿 mockup 与前端渲染一致）。刻度写成 `h-7`、`px-2.5` 这样的类，数值是「刻度 × 3.25px」：`h-7` = 22.75px，`h-8` = 26px，`p-2` = 6.5px，`size-4` = 13px。写成 rem 的任意值与宽度档位（`max-w-3xl` 等）同样按 13px 缩放。下表的「尺寸」是实际渲染值；窗口框架的三处与对话框、抽屉宽度是固定 px 令牌，不随刻度变化。

| 元素 | 尺寸 |
|---|---|
| 标题栏 `--titlebar-height` | 固定 40px |
| 侧栏 `--sidebar-width` | 固定 224px，可收起 |
| 状态栏 `--statusbar-height` | 固定 24px |
| 对话框 `--dialog-width` | 固定 520px（`max-w-(--dialog-width)`，窄窗口时收到视口宽减 2rem），最高 85vh；复杂确认可用更宽的类覆盖 |
| 抽屉 `.sheet` | 宽 560px，位于标题栏和状态栏之间 |
| 页面标题条 `.page-header` | `h-12` = 39px |
| 工具条 `.toolbar` | `h-10` = 32.5px |
| 卡片标题 `.card-header` | `h-9` = 29.25px |
| 按钮、输入框、下拉 | `h-7` = 22.75px（`.btn-sm` `h-6` = 19.5px，`.btn-lg` `h-8` = 26px） |
| 表格行 `.tbl` | `h-8` = 26px；`.tbl-compact` `h-7` = 22.75px |
| 导航项、树节点、菜单项 | `h-7` = 22.75px |
| Tab | `h-8` = 26px |
| 徽标 `.badge` | `h-5` = 16.25px；标签 `.tag` `h-4.5` = 14.625px |
| 图标 | `size-4` = 13px 默认；按钮内 `size-3.5` = 11.375px；徽标内 `size-3` = 9.75px |

最小窗口尺寸建议 1180 × 720。稿子按 1440 × 900 设计，侧栏展开时内容区宽 1216px（1440 − 224）。

圆角按 px 定义，不受刻度影响：`--radius` 为 6px。`rounded-sm` 4px（徽标、标签、树节点）、`rounded-md` 6px（按钮、输入框）、`rounded-lg` 8px（卡片）、`rounded-xl` 12px（对话框）。

## 5. 阴影与层级

界面主要靠边框和底色分层，阴影只给浮起的东西。

| Token | 用途 |
|---|---|
| `--elevation-xs`（工具类 `shadow-xs`） | 输入框、描边按钮的 1px 底边 |
| `--elevation-popover`（`shadow-popover`） | 菜单、下拉、命令面板、toast |
| `--elevation-dialog`（`shadow-dialog`） | 对话框、抽屉 |

层次从下到上：`background`（画布）→ `card`（面板）→ `surface-sunken`（面板内的表头和内嵌区）→ `popover`（浮层）。深色主题里浮层比面板亮一级，并带一圈 1px 的半透明白色描边，因为深色背景上阴影不明显。

## 6. 图标

- 图标库：[Lucide](https://lucide.dev)（ISC 许可），与 shadcn/ui 的默认一致。实现时用 `lucide-react`。
- 线宽 1.75，尺寸 16 / 14 / 12px，颜色继承文字色（`currentColor`）。
- 一个概念只用一个图标，全应用一致。稿子里用到的对应关系：

| 概念 | 图标 | 概念 | 图标 |
|---|---|---|---|
| 域 | `network` | 只读 | `lock` |
| LDAP 目录 | `folder-tree` | 写模式 | `lock-open` |
| 用户 / 组 | `user` / `users` | 审批 | `stamp` |
| 计算机 | `monitor` | 风险 | `triangle-alert`、`shield-alert` |
| OU | `folders` | 范围 | `crosshair` |
| 终端 | `square-terminal` | 探测 | `radar` |
| 任务 | `list-checks` | AI 代理 | `bot` |
| 凭据 | `key-round` | 审计 | `file-clock` |
| 组策略 | `scroll-text` | 概览 | `layout-dashboard` |

- 只有图标的按钮必须有 `title` 和 `aria-label`。
- 不使用彩色图标、双色图标和 emoji。

## 7. 窗口框架

> 状态：**设计目标，代码尚未实现**（截至 2026-12-07，代码中没有 `TitleBarStyle` 设置）。

MyGo 窗口使用 `TitleBarStyle: hiddenInset`，系统保留原生的窗口控制按钮，页面自己画 40px 高的标题栏。

| | macOS | Windows |
|---|---|---|
| 窗口按钮 | 左上角原生交通灯，标题栏左侧留 76px | 右上角原生三个按钮，各 46px 宽，标题栏右侧留 138px |
| 应用标识 | 不显示（Dock 和菜单栏已有） | 左侧显示图标和“TouchAD” |
| 快捷键提示 | `⌘K` | `Ctrl K` |
| 拖动 | 标题栏空白处 `--app-region: drag`，其中的按钮、输入框 `no-drag` | 相同 |

标题栏从左到右：侧栏开关、项目与域切换、全局搜索（相对窗口居中）、只读或写模式芯片、待审批数、运行中任务数、主题切换、当前操作者。

状态栏从左到右：当前域控制器与延迟、绑定身份、项目范围与到期日；右侧是任务计数、MCP 服务状态、审计记录状态、版本号。

## 8. 组件清单

下表列出稿子里用到的全部组件、参考实现的类名，以及对应的 shadcn/ui 组件。“自建”表示 shadcn 没有现成的，需要基于它的基础组件组合。

| 组件 | 参考类名 | shadcn/ui | 说明 |
|---|---|---|---|
| 按钮 | `.btn` + `-primary` `-outline` `-ghost` `-danger` `-danger-outline` `-icon` `-sm` `-lg` | Button | 一个视图里只有一个 primary。破坏性操作用 `-danger`，且只出现在确认对话框里 |
| 输入框 | `.input`、`.input-group` | Input | 带前后缀的用 input-group |
| 下拉选择 | `.select` | Select | |
| 复选、单选、开关 | `.checkbox`、`.radio`、`.switch` | Checkbox、RadioGroup、Switch | 开关只用于立即生效的设置。需要系统确认框才能改的安全开关不画成开关，画成“当前状态 + 带省略号的按钮”（见 `settings.html`） |
| 分段控件 | `.segmented` | ToggleGroup | 2 到 4 个互斥视图 |
| 徽标 | `.badge` + 状态后缀 | Badge | 表达状态，必带图标或圆点 |
| 标签 | `.tag` | Badge（secondary） | 表达分类，无状态含义 |
| 状态点 | `.dot` + 后缀、`.dot-hollow`、`.dot-pulse` | 自建 | 见 2.4 |
| 计数 | `.count` + 后缀 | 自建 | 导航和标题栏上的数字 |
| 卡片 | `.card`、`.card-header`、`.card-title` | Card | |
| 内嵌区 | `.well` | 自建 | 代码、LDIF、原始值 |
| 提示条 | `.callout` + `-info` `-warning` `-danger` `-agent` | Alert | |
| 表格 | `.tbl`、`.tbl-compact`、`.th-sort` | Table + TanStack Table | 表头吸顶；需要虚拟滚动（上万行）；列可排序、可调宽、可隐藏 |
| 树 | `.tree-row` | 自建 | 懒加载子节点；LDAP Explorer、文件浏览、OU |
| Tab | `.tabs`、`.tab` | Tabs | 下划线式，可带计数 |
| 定义列表 | `.dl` | 自建 | 属性面板的键值对 |
| 菜单 | `.menu`、`.menu-item`、`.menu-label`、`.menu-sep` | DropdownMenu、ContextMenu | |
| 命令面板 | 见 `shell.js` 的搜索浮层 | Command | 全局搜索 |
| 对话框 | `.scrim`、`.dialog` + `-header` `-body` `-footer` | Dialog、AlertDialog | 初始焦点在取消按钮上，与系统确认框的默认按钮一致 |
| 终端暂扣层 | 见 `computer-detail.html` 的 Terminal | 自建（AlertDialog 的非模态变体） | 画在 xterm 容器之外，用应用的浮层底色，不用终端色 |
| 常驻安全警示 | `T.alertBanner`（`shell.js`） | Alert | 标题栏下方通栏；明文绑定或跳过证书校验时在该域的每一页显示，不能关闭 |
| 抽屉 | `.sheet` | Sheet | 不离开列表的详情 |
| Toast | 见 `states.html` | Sonner | 右下角，状态栏之上 |
| 骨架屏 | `.skeleton` | Skeleton | |
| 空状态 | `.empty`、`.empty-icon`、`.empty-title`、`.empty-text` | 自建 | |
| 键帽 | `.kbd` | Kbd | |
| 终端 | `.term`、`.term-cursor` | xterm.js | 见 2.5 |
| 步骤条 | 见 `tasks.html` 批量确认 | 自建 | |
| 分段进度条 | 见 `tasks.html`、`overview.html` | 自建 | 段间 2px 间隙，下方带图例 |
| 窗口框架 | `.titlebar`、`.nav-item`、`.statusbar`、`.status-item` | Sidebar | |

交互状态的统一规则：

- 悬停用 `--accent` 底色。选中用 `--selection` 底色加左侧 2px `--selection-border`。
- 焦点环是 2px `--ring`，外偏移 1px，只在键盘操作时显示（`:focus-visible`）。
- 禁用是降低不透明度（45%）并且不响应点击。因只读模式或权限被禁用的控件要说明原因：原因文字放在一个元素里，用 `aria-describedby` 关联到控件，鼠标悬停时显示为 Tooltip。只写在 `title` 里不够，键盘和读屏用户读不到。
- 默认 `user-select: none`。数据区域（表格单元格、属性值、终端、代码块）加 `.selectable` 以允许选中复制。

### 8.1 可访问性的实现要求

稿子里的开关、输入框、下拉、Tab、导航项大多是 `span` 和 `div`，只为出图。`shell.js` 在加载后给它们补了 `role`、`tabindex`、`aria-*` 和键盘处理，方便在浏览器里用键盘走一遍，但这不是实现方式。实现按下面的要求做：

- **用原生元素或 Radix 基础组件。** 按钮是 `<button>`，输入是 `<input>`，链接是 `<a>`。shadcn/ui 的 Switch、Checkbox、RadioGroup、Select、Tabs、ToggleGroup、DropdownMenu、Dialog 都基于 Radix，自带角色、键盘操作和焦点管理，不要用 `div` 重写。
- **角色与状态**：开关是 `role="switch"` 加 `aria-checked`；分段控件是 `role="radiogroup"` 加 `role="radio"`；Tab 是 `tablist` / `tab` / `tabpanel` 加 `aria-selected`；当前导航项是 `aria-current="page"`；可排序的表头带 `aria-sort`；树是 `role="tree"` / `treeitem` 加 `aria-expanded`，方向键移动。
- **名字**：只有图标的按钮必须有 `aria-label`。输入框有可见的 `<label>` 或 `aria-label`，占位符不算名字。
- **对话框**：`role="dialog"`（会打断流程的用 `alertdialog`）、`aria-modal="true"`、`aria-labelledby` 指向标题。打开时焦点进入对话框，**初始焦点落在取消按钮上**（与系统原生确认框一致，默认按钮和 Esc 都是取消）；Tab 在对话框内循环；Esc 关闭；关闭后焦点回到打开它的控件。破坏性按钮不设为默认按钮，回车不触发它。
- **焦点可见**：所有可交互元素都能用 Tab 到达，焦点环按上面的规则显示。不要用 `outline: none` 去掉而不给替代。
- **状态不只靠颜色**：状态徽标必带图标或圆点加文字（已是本设计系统的规则）；空心点表示“仅目录”。
- **动态内容**：toast 和后台任务结果用 `aria-live="polite"`；常驻安全警示和错误用 `role="alert"`。终端区域不做 live region。
- **动效**：尊重 `prefers-reduced-motion`，脉冲点和骨架屏的动画在该设置下停掉。

没有验证过的部分：稿子没有用读屏软件实测，也没有在 Windows 高对比度模式下看过。这两项留到实现阶段在真实窗口里检查。

## 9. 接入 Tailwind 与 shadcn/ui

> **稿子的代码只作视觉参考，不能照抄。** `design/mockups/` 是为了出图写的静态页：页面里有内联 `<script>`，示例数据用字符串拼接后写进 `innerHTML`，还有 `style=""` 内联样式。这三样在产品里都不允许：应用的 CSP 是 `script-src 'self'`、`style-src 'self'`（`ARCHITECTURE.md` §2.2），内联脚本和内联样式会被拦下；来自目标环境的任何字符串（LDAP 属性、主机名、事件日志、命令输出）必须按纯文本渲染，禁止 `dangerouslySetInnerHTML`（`AGENTS.md`）。能直接拿走的只有 `tokens.css`、9.2 的 `@theme inline` 和组件的类名与尺寸；结构用 React 组件按第 8 节重写，需要按数据计算的尺寸（树的缩进、进度条宽度）用类名或 CSS 变量的受控取值实现，不写 `style` 属性。

### 9.1 CSS 变量

把 [`design/mockups/assets/tokens.css`](../../design/mockups/assets/tokens.css) 整个复制到前端工程（例如 `src/styles/tokens.css`），并把两个字体文件一起带上，或者改用 `@fontsource-variable/inter` 和 `@fontsource-variable/jetbrains-mono` 两个包。

变量名与 shadcn/ui 一致，`npx shadcn add` 生成的组件不用改就能用上这套颜色。

两点注意：

- `npx shadcn init` 会往全局样式里写一段它自己的 `:root { … }` 和 `.dark { … }`（oklch 取值）以及一段 `@theme inline`。这两段要**删掉**，只保留从 `tokens.css` 引入的变量和 9.2 的 `@theme inline`，否则后写的那份会覆盖这套颜色。
- 主题切换的方式是在 `<html>` 上加或去掉 `class="dark"`。这个类由前端在首帧之前设置：设置为“跟随系统”时取 `prefers-color-scheme`（并监听变化），否则取保存的主题；同时调用 `mygo.Theme` 让原生窗口框架跟着变。参考写法见 [`design/mockups/assets/boot.js`](../../design/mockups/assets/boot.js)（它从 URL 取值，实现时改成从设置取值，并且必须是外链脚本）。

变量值是十六进制，不是 shadcn 旧模板里的 HSL 分量。原因是十六进制可以直接对照设计稿，也能直接给 xterm.js 这类需要具体色值的库使用。

### 9.2 Tailwind v4（工程采用的版本）

稿子用的是 Tailwind v4.3，CSS 优先配置，没有 `tailwind.config.js`。把下面这段放进入口 CSS：

```css
@import "tailwindcss";
@import "./tokens.css";

@custom-variant dark (&:where(.dark, .dark *));
/* 可选：按平台和只读模式写样式，例如 mac:pl-[76px]、ro:hidden */
@custom-variant mac (&:where([data-platform="mac"], [data-platform="mac"] *));
@custom-variant win (&:where([data-platform="win"], [data-platform="win"] *));
@custom-variant ro (&:where([data-mode="ro"], [data-mode="ro"] *));

@theme inline {
  --color-background: var(--background);
  --color-foreground: var(--foreground);
  --color-card: var(--card);
  --color-card-foreground: var(--card-foreground);
  --color-popover: var(--popover);
  --color-popover-foreground: var(--popover-foreground);
  --color-primary: var(--primary);
  --color-primary-foreground: var(--primary-foreground);
  --color-secondary: var(--secondary);
  --color-secondary-foreground: var(--secondary-foreground);
  --color-muted: var(--muted);
  --color-muted-foreground: var(--muted-foreground);
  --color-accent: var(--accent);
  --color-accent-foreground: var(--accent-foreground);
  --color-destructive: var(--destructive);
  --color-destructive-foreground: var(--destructive-foreground);
  --color-border: var(--border);
  --color-input: var(--input);
  --color-ring: var(--ring);

  --color-sidebar: var(--sidebar);
  --color-sidebar-foreground: var(--sidebar-foreground);
  --color-sidebar-primary: var(--sidebar-primary);
  --color-sidebar-primary-foreground: var(--sidebar-primary-foreground);
  --color-sidebar-accent: var(--sidebar-accent);
  --color-sidebar-accent-foreground: var(--sidebar-accent-foreground);
  --color-sidebar-border: var(--sidebar-border);
  --color-sidebar-ring: var(--sidebar-ring);

  --color-chart-1: var(--chart-1);
  --color-chart-2: var(--chart-2);
  --color-chart-3: var(--chart-3);
  --color-chart-4: var(--chart-4);
  --color-chart-5: var(--chart-5);

  --color-sunken: var(--surface-sunken);
  --color-border-strong: var(--border-strong);
  --color-subtle-foreground: var(--subtle-foreground);
  --color-link: var(--link);
  --color-selection: var(--selection);
  --color-selection-border: var(--selection-border);
  --color-overlay: var(--overlay);

  --color-success: var(--success);
  --color-success-subtle: var(--success-subtle);
  --color-success-border: var(--success-border);
  --color-warning: var(--warning);
  --color-warning-subtle: var(--warning-subtle);
  --color-warning-border: var(--warning-border);
  --color-danger: var(--danger);
  --color-danger-subtle: var(--danger-subtle);
  --color-danger-border: var(--danger-border);
  --color-info: var(--info);
  --color-info-subtle: var(--info-subtle);
  --color-info-border: var(--info-border);
  --color-agent: var(--agent);
  --color-agent-subtle: var(--agent-subtle);
  --color-agent-border: var(--agent-border);
  --color-neutral: var(--neutral);
  --color-neutral-subtle: var(--neutral-subtle);
  --color-neutral-border: var(--neutral-border);

  --color-term: var(--term-background);
  --color-term-foreground: var(--term-foreground);
  --color-term-muted: var(--term-muted);
  --color-term-border: var(--term-border);
  --color-term-selection: var(--term-selection);
  --color-term-red: var(--term-red);
  --color-term-green: var(--term-green);
  --color-term-yellow: var(--term-yellow);
  --color-term-blue: var(--term-blue);
  --color-term-magenta: var(--term-magenta);
  --color-term-cyan: var(--term-cyan);

  --font-sans: var(--font-family-sans);
  --font-mono: var(--font-family-mono);

  --text-2xs: 11px;
  --text-2xs--line-height: 16px;
  --text-xs: 12px;
  --text-xs--line-height: 16px;
  --text-sm: 13px;
  --text-sm--line-height: 20px;
  --text-base: 14px;
  --text-base--line-height: 20px;
  --text-lg: 16px;
  --text-lg--line-height: 24px;
  --text-xl: 20px;
  --text-xl--line-height: 28px;
  --text-2xl: 24px;
  --text-2xl--line-height: 32px;

  --radius-sm: calc(var(--radius) - 2px);
  --radius-md: var(--radius);
  --radius-lg: calc(var(--radius) + 2px);
  --radius-xl: calc(var(--radius) + 6px);

  --shadow-xs: var(--elevation-xs);
  --shadow-popover: var(--elevation-popover);
  --shadow-dialog: var(--elevation-dialog);
}

@layer base {
  *, ::before, ::after { border-color: var(--border); }
  html { font-family: var(--font-family-sans); font-size: 13px; line-height: 20px; }
  body { background: var(--background); color: var(--foreground); }
}
```

这段与 `design/mockups/assets/src.css` 的开头相同。字体和阴影的源变量叫 `--font-family-*` 和 `--elevation-*`，与 Tailwind 的主题变量 `--font-*`、`--shadow-*` 不同名：同名会写成 `--font-sans: var(--font-sans)` 这样的自引用，只在 `tokens.css` 不处于任何 `@layer` 时碰巧可用。接入后可以直接写 `bg-card`、`text-muted-foreground`、`border-danger-border`、`bg-agent-subtle`、`text-2xs` 这样的类。

`components.json` 里把 `tailwind.cssVariables` 设为 `true`、`tailwind.config` 留空（v4 写法），`iconLibrary` 设为 `lucide`。

### 9.3 Tailwind v3（备用，工程不使用）

```ts
// tailwind.config.ts
import type { Config } from "tailwindcss";

const v = (name: string) => `var(--${name})`;
const status = (name: string) => ({
  DEFAULT: v(name),
  subtle: v(`${name}-subtle`),
  border: v(`${name}-border`),
});

export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        background: v("background"),
        foreground: v("foreground"),
        card: { DEFAULT: v("card"), foreground: v("card-foreground") },
        popover: { DEFAULT: v("popover"), foreground: v("popover-foreground") },
        primary: { DEFAULT: v("primary"), foreground: v("primary-foreground") },
        secondary: { DEFAULT: v("secondary"), foreground: v("secondary-foreground") },
        muted: { DEFAULT: v("muted"), foreground: v("muted-foreground") },
        accent: { DEFAULT: v("accent"), foreground: v("accent-foreground") },
        destructive: { DEFAULT: v("destructive"), foreground: v("destructive-foreground") },
        border: { DEFAULT: v("border"), strong: v("border-strong") },
        input: v("input"),
        ring: v("ring"),
        sidebar: {
          DEFAULT: v("sidebar"),
          foreground: v("sidebar-foreground"),
          primary: v("sidebar-primary"),
          "primary-foreground": v("sidebar-primary-foreground"),
          accent: v("sidebar-accent"),
          "accent-foreground": v("sidebar-accent-foreground"),
          border: v("sidebar-border"),
          ring: v("sidebar-ring"),
        },
        chart: { 1: v("chart-1"), 2: v("chart-2"), 3: v("chart-3"), 4: v("chart-4"), 5: v("chart-5") },
        sunken: v("surface-sunken"),
        "subtle-foreground": v("subtle-foreground"),
        link: v("link"),
        selection: { DEFAULT: v("selection"), border: v("selection-border") },
        overlay: v("overlay"),
        success: status("success"),
        warning: status("warning"),
        danger: status("danger"),
        info: status("info"),
        agent: status("agent"),
        neutral: status("neutral"),
        term: {
          DEFAULT: v("term-background"),
          foreground: v("term-foreground"),
          muted: v("term-muted"),
          border: v("term-border"),
          selection: v("term-selection"),
          red: v("term-red"),
          green: v("term-green"),
          yellow: v("term-yellow"),
          blue: v("term-blue"),
          magenta: v("term-magenta"),
          cyan: v("term-cyan"),
        },
      },
      fontFamily: { sans: v("font-family-sans"), mono: v("font-family-mono") },
      fontSize: {
        "2xs": ["11px", "16px"],
        xs: ["12px", "16px"],
        sm: ["13px", "20px"],
        base: ["14px", "20px"],
        lg: ["16px", "24px"],
        xl: ["20px", "28px"],
        "2xl": ["24px", "32px"],
      },
      borderRadius: {
        sm: "calc(var(--radius) - 2px)",
        md: "var(--radius)",
        lg: "calc(var(--radius) + 2px)",
        xl: "calc(var(--radius) + 6px)",
      },
      boxShadow: { xs: v("elevation-xs"), popover: v("elevation-popover"), dialog: v("elevation-dialog") },
    },
  },
} satisfies Config;
```

v3 下有一个限制：颜色是 `var()` 引用，所以 `bg-primary/50` 这种透明度修饰符不生效。稿子没有依赖它，需要半透明的地方都有专门的 `-subtle` token。v4 没有这个限制。

这段 v3 配置是按 token 名对照写出的，没有在 v3 工程里实际构建过；稿子本身只用 v4 构建。

### 9.4 平台与只读模式的挂载点

> 状态：只有 `class="dark"` 已实现（`frontend/src/lib/theme.tsx:50`）。`data-platform`、`data-mode` 目前只作为 `frontend/src/styles/theme.css:7–9` 的 `@custom-variant` 选择器出现，应用代码不设置它们；`data-write` 与下文的全局禁用规则在代码里都还没有。下面是计划中的挂载点。

应用启动时在 `<html>` 上设置三个标记，样式和组件据此分支：

| 标记 | 取值 | 来源 |
|---|---|---|
| `class="dark"` | 有或无 | 设置里的主题；默认跟随系统 |
| `data-platform` | `mac`、`win` | Go 侧的 `runtime.GOOS` |
| `data-mode` | `ro`、`rw` | 当前工作区是否开启写模式 |

只读模式下，所有会产生写操作的控件带 `data-write` 属性，由一条全局规则统一禁用：`[data-mode="ro"] [data-write] { opacity: .45; pointer-events: none }`。这只是界面表现，真正的拦截必须在 Go 侧做。
