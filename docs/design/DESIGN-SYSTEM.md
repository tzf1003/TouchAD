# TouchAD 设计系统 v1

本文定义 TouchAD 桌面端的视觉与组件规范，并给出可直接接入 Tailwind + shadcn/ui 的 token。

- Token 的唯一来源是 [`design/mockups/assets/tokens.css`](../../design/mockups/assets/tokens.css)。本文中的数值与该文件一致；两者不一致时以文件为准。
- 组件样式的参考实现在 [`design/mockups/assets/src.css`](../../design/mockups/assets/src.css)（Tailwind v4，`@layer components`）。
- 各屏的用法见 [`UI-DESIGN.md`](./UI-DESIGN.md)，成品截图在 [`design/screenshots/`](../../design/screenshots/)。

## 1. 设计原则

1. **密度优先。** 用户是运维和演练人员，一屏要能看到几十行对象。正文 13px，行高 28 到 32px，间距以 4px 为基数。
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
| `--muted-foreground` | `#5a6473` | `#8d97a6` | 次要文字 |
| `--accent` | `#e9ecf1` | `#1f252f` | 悬停、激活行底色 |
| `--destructive` | `#c8322b` | `#cf3f37` | 破坏性操作的实心按钮 |
| `--border` | `#dde1e7` | `#242b36` | 默认分隔线 |
| `--input` | `#ccd2da` | `#2f3743` | 输入框边框 |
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
| `--border-strong` | `#c3cad3` | `#36404d` | 需要在 `--muted` 上仍可见的分隔线、复选框边框 |
| `--subtle-foreground` | `#687281` | `#7d8796` | 第三级文字：时间戳、单位、占位符 |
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

接 xterm.js 时把这些值填进 `ITheme`（`background`、`foreground`、`cursor`、`selectionBackground` 和 8 个 ANSI 色）。

### 2.6 图表色

`--chart-1` 到 `--chart-5` 依次为蓝、绿、琥珀、紫、灰，取值与对应的状态主色相同。图表规则：一个坐标轴；分段条之间留 2px 间隙；多于一个系列时必须有图例；数值文字用正文色而不是系列色。

### 2.7 对比度

以下是按 WCAG 相对亮度公式对 tokens.css 中的值计算出的对比度。

| 前景 / 背景 | 浅色 | 深色 |
|---|---|---|
| `foreground` / `card` | 17.8 | 14.2 |
| `muted-foreground` / `card` | 6.0 | 6.0 |
| `muted-foreground` / `background` | 5.5 | 6.4 |
| `subtle-foreground` / `card` | 4.9 | 4.9 |
| `primary-foreground` / `primary` | 5.5 | 4.8 |
| `link` / `card` | 6.3 | 7.5 |
| `success` / `success-subtle` | 4.8 | 6.5 |
| `warning` / `warning-subtle` | 4.8 | 7.2 |
| `danger` / `danger-subtle` | 4.5 | 5.9 |
| `info` / `info-subtle` | 5.4 | 6.9 |
| `agent` / `agent-subtle` | 4.9 | 6.4 |
| `neutral` / `neutral-subtle` | 4.6 | 5.4 |
| `term-foreground` / `term-background` | 13.7 | 13.7 |

所有文字组合都不低于 4.5:1。已知的例外：`subtle-foreground` 放在侧栏底色（浅色 `#edeff3`）上是 4.2:1，所以侧栏里不用第三级文字承载信息。`--border` 与 `--input` 对卡片的对比度是 1.2 到 1.5:1，它们只做分隔，控件的可辨识性由焦点环和文字保证。

## 3. 字体与字号

| 用途 | 字体栈 |
|---|---|
| 界面 `--font-sans` | Inter Variable → 系统字体（`-apple-system`、Segoe UI Variable）→ 中文回退 PingFang SC、Microsoft YaHei UI、Noto Sans CJK SC |
| 等宽 `--font-mono` | JetBrains Mono Variable → SF Mono、Cascadia Mono、Consolas |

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

## 4. 间距、尺寸与圆角

间距以 4px 为基数（Tailwind 默认刻度）。常用值：4（图标与文字）、8（控件之间）、12（卡片内边距、卡片之间）、16（页面边距）。

| 元素 | 尺寸 |
|---|---|
| 标题栏 `--titlebar-height` | 40px |
| 侧栏 `--sidebar-width` | 224px，可收起 |
| 状态栏 `--statusbar-height` | 24px |
| 页面标题条 `.page-header` | 48px |
| 工具条 `.toolbar` | 40px |
| 卡片标题 `.card-header` | 36px |
| 按钮、输入框、下拉 | 28px（`.btn-sm` 24px，`.btn-lg` 32px） |
| 表格行 `.tbl` | 32px；`.tbl-compact` 28px；设置里可选 40px |
| 导航项、树节点、菜单项 | 28px |
| Tab | 32px |
| 徽标 `.badge` | 20px；标签 `.tag` 18px |
| 图标 | 16px 默认；按钮内 14px；状态栏、徽标内 12px |
| 对话框 | 宽 520px（复杂确认 580px），最高 86vh |
| 抽屉 `.sheet` | 宽 560px，位于标题栏和状态栏之间 |

最小窗口尺寸建议 1180 × 720。稿子按 1440 × 900 设计，侧栏展开时内容区宽 1216px。

圆角：`--radius` 为 6px。`rounded-sm` 4px（徽标、标签、树节点）、`rounded-md` 6px（按钮、输入框）、`rounded-lg` 8px（卡片）、`rounded-xl` 12px（对话框）。

## 5. 阴影与层级

界面主要靠边框和底色分层，阴影只给浮起的东西。

| Token | 用途 |
|---|---|
| `--shadow-xs` | 输入框、描边按钮的 1px 底边 |
| `--shadow-popover` | 菜单、下拉、命令面板、toast |
| `--shadow-dialog` | 对话框、抽屉 |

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
| 复选、单选、开关 | `.checkbox`、`.radio`、`.switch` | Checkbox、RadioGroup、Switch | 开关只用于立即生效的设置 |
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
| 对话框 | `.scrim`、`.dialog` + `-header` `-body` `-footer` | Dialog、AlertDialog | |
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
- 禁用是降低不透明度（45%）并且不响应点击。因只读模式被禁用的控件要在 `title` 里说明原因。
- 默认 `user-select: none`。数据区域（表格单元格、属性值、终端、代码块）加 `.selectable` 以允许选中复制。

## 9. 接入 Tailwind 与 shadcn/ui

### 9.1 CSS 变量

把 [`design/mockups/assets/tokens.css`](../../design/mockups/assets/tokens.css) 整个复制到前端工程（例如 `src/styles/tokens.css`），并把两个字体文件一起带上，或者改用 `@fontsource-variable/inter` 和 `@fontsource-variable/jetbrains-mono` 两个包。

变量名与 shadcn/ui 一致，`npx shadcn add` 生成的组件不用改就能用上这套颜色。主题切换的方式是在 `<html>` 上加或去掉 `class="dark"`。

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

  --font-sans: var(--font-sans);
  --font-mono: var(--font-mono);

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

  --shadow-xs: var(--shadow-xs);
  --shadow-popover: var(--shadow-popover);
  --shadow-dialog: var(--shadow-dialog);
}

@layer base {
  *, ::before, ::after { border-color: var(--border); }
  html { font-family: var(--font-sans); font-size: 13px; line-height: 20px; }
  body { background: var(--background); color: var(--foreground); }
}
```

这段与 `design/mockups/assets/src.css` 的开头相同。接入后可以直接写 `bg-card`、`text-muted-foreground`、`border-danger-border`、`bg-agent-subtle`、`text-2xs` 这样的类。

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
      fontFamily: { sans: v("font-sans"), mono: v("font-mono") },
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
      boxShadow: { xs: v("shadow-xs"), popover: v("shadow-popover"), dialog: v("shadow-dialog") },
    },
  },
} satisfies Config;
```

v3 下有一个限制：颜色是 `var()` 引用，所以 `bg-primary/50` 这种透明度修饰符不生效。稿子没有依赖它，需要半透明的地方都有专门的 `-subtle` token。v4 没有这个限制。

这段 v3 配置是按 token 名对照写出的，没有在 v3 工程里实际构建过；稿子本身只用 v4 构建。

### 9.4 平台与只读模式的挂载点

应用启动时在 `<html>` 上设置三个标记，样式和组件据此分支：

| 标记 | 取值 | 来源 |
|---|---|---|
| `class="dark"` | 有或无 | 设置里的主题；默认跟随系统 |
| `data-platform` | `mac`、`win` | Go 侧的 `runtime.GOOS` |
| `data-mode` | `ro`、`rw` | 当前工作区是否开启写模式 |

只读模式下，所有会产生写操作的控件带 `data-write` 属性，由一条全局规则统一禁用：`[data-mode="ro"] [data-write] { opacity: .45; pointer-events: none }`。这只是界面表现，真正的拦截必须在 Go 侧做。
