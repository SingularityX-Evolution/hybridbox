# Hybridbox 文档站

Fumadocs + Next.js，中文指南、实际控制面 API 与本机 Web bridge 参考。它是独立文档入口，不读取运行环境的账号、CLI 配置、密钥或数据库。

## 运行

需要 Node.js 22+ 与 npm。所有直接依赖固定版本，传递依赖与 integrity 记录在 `package-lock.json`。不需要全局安装工具。

```sh
cd sites/docs
npm ci
npm run check:content
npm run build
npm run typecheck
npm start
```

浏览 `http://127.0.0.1:4181/docs`。开发模式使用 `npm run dev`。根路径跳转到文档首页；`/api/search` 提供本地文档检索，`/llms.txt` 和 `/llms-full.txt` 只导出本目录内的公开 MDX 内容。

构建前确认有足够磁盘余量。`.next/cache`、项目 npm 下载缓存可清理；运行预览需要 `.next` 构建产物与 `node_modules`。不要为了文档站清理 VM 或其他项目。

## 内容归属

- `content/docs`：本站唯一正文来源，按 MDX/frontmatter + `meta.json` 组织。
- `api` 介绍控制面与本地 Python 桥的不同接口。
- `reference.mdx` 说明功能边界及验证方法。
- [Web 控制台](../../docs/web-console.md) 介绍本地开发流程。

更新 API 文档前检查 `internal/control` handler、`internal/protocol` 类型与权限测试。更新 CLI 例子前检查 `cmd/sbx`。不生成假 SDK、假 OpenAPI、假快照路由或未验证成功结果。

## 设计和验证

使用 Fumadocs 原生侧栏、页内目录、代码块、检索和明暗主题；延续控制台的灰黑与薄荷绿品牌。首页先给到真实任务入口，接口参考按身份、请求、异步语义和恢复边界展开。无额外字体下载、CDN 运行依赖、AI 聊天或凭证输入表单。

运行 `npm run check:content` 检查 MDX 元数据、链接和导航。

实现依据：[Fumadocs Next.js 安装](https://www.fumadocs.dev/docs/manual-installation/next)、[MDX](https://www.fumadocs.dev/docs/mdx/next)、[Docs Layout](https://www.fumadocs.dev/docs/ui/layouts/docs)、[搜索](https://www.fumadocs.dev/docs/search/orama)。
