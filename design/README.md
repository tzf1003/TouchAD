# TouchAD 设计稿

| 目录 | 内容 |
|---|---|
| [`mockups/`](./mockups/) | 高保真可交互静态稿（HTML + Tailwind v4）。用浏览器打开 [`mockups/index.html`](./mockups/index.html)，无需构建和联网 |
| [`screenshots/`](./screenshots/) | 30 屏截图，每屏深色、浅色各一张，1440 × 900 |

说明文档在 [`docs/design/`](../docs/design/)：

- [`UI-DESIGN.md`](../docs/design/UI-DESIGN.md)：信息架构、各屏说明、关键交互、设计取舍、待负责人决定的事项。
- [`DESIGN-SYSTEM.md`](../docs/design/DESIGN-SYSTEM.md)：色板、字体、间距、组件清单，以及可直接用于 Tailwind / shadcn 的 token。

稿子里的域名、主机、账号和任务都是虚构的示例数据。

## 修改稿子

```sh
cd design/mockups
npm ci
npm run build      # 生成 assets/app.css 和 assets/icons.js（两者都已提交）
npm run shots      # 用本机 Chrome 重新生成 ../screenshots/*.png
```

- 颜色等 token 只改 `mockups/assets/tokens.css`，它是唯一来源。
- 组件样式在 `mockups/assets/src.css`；标题栏、侧栏、状态栏在 `mockups/assets/shell.js`。
- 图标用 Lucide。`tools/build-icons.mjs` 只识别字面量图标名，用到新图标后重新运行 `npm run build`。
- 截图脚本需要本机装有 Chrome，路径可用环境变量 `CHROME_PATH` 指定。
