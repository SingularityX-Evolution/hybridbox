# Hybridbox Web 控制台

[本地桥](../scripts/console.py)通过已登录的开发客户端访问控制面。Web SSO 部署使用独立的 [OIDC 网关](../internal/websso/server.go)。登录页和控制台共用控制台目录中的 `prefs.js`、`theme.css` 和 `favicon.svg`，不使用[入口页](../sites/landing/README.md)的样式。

## 本地实验室

在 Apple 芯片 Mac 上准备 Lima、构建产物与[镜像](../images/README.md)。将 `SBX_ENVIRONMENT` 指向 `scripts/prepare-mac.py` 生成的单个环境 JSON 文件。以下命令启动本地实验室，后续在控制台创建实例会分配实际的 VM 和磁盘。

```sh
state="$(TMPDIR=/private/tmp mktemp -d -t hybridbox)"
python3 scripts/dev.py up --state "$state" --environment "$SBX_ENVIRONMENT"
python3 scripts/console.py start --state "$state" --port 4180
```

使用命令输出的一次性链接打开浏览器。链接可建立本地会话，请勿分享。开发身份过期时，使用同一状态目录重新运行 `dev.py up`。Web 写请求校验来源和 CSRF。控制台可以查看节点、提交生命周期请求、连接终端和浏览授权目录。

## 界面

控制台提供中文和英文、浅色和深色两种外观。首次打开时跟随浏览器语言和系统外观，切换后立即生效并记在当前浏览器中，已填写的表单、打开的实例和终端会话保持不变。实例名称、路径、命令、日志和终端输出不翻译。

| 按键 | 作用 |
| --- | --- |
| ⌘K / Ctrl+K | 搜索实例、计算节点和操作 |
| / | 搜索当前列表 |
| j、k 或 ↓、↑ | 在列表中移动，Enter 打开 |
| Esc | 关闭窗口，或从实例返回列表 |
| ? | 显示全部按键 |

终端获得焦点时，按键交给来宾程序。终端下方标明返回控制台的组合键。切换到计算节点、操作记录或团队页面时，已连接的终端保持运行；关闭实例、打开另一台实例、失去权限、退出登录或闲置 5 分钟后断开。单键操作可以在账号菜单中关闭。

修改共享权限或成员角色后，可以在提示中撤销，撤销会提交一次改回原值的新请求。结果为“未知”的操作只能核对，控制台不提供重试。

## 新增静态文件

本地桥和 Web 网关只提供名单内的文件。新增控制台文件时，同时更新 `scripts/console.py` 的 `CONSOLE_ASSETS` 和 `internal/websso/server.go` 的 `publicAsset`。两处测试会检查页面引用的每个文件。内容安全策略不允许内联脚本和外部来源。

界面文字写在 `sites/console/i18n.js` 中，两种语言的键须一致。

## 检查

单元测试不需要浏览器：

```sh
node --test sites/console/*.test.cjs sites/login/*.test.cjs
```

浏览器测试使用内存中的示例数据，不连接控制面或虚拟机。需要安装 Playwright，路径可由 `PLAYWRIGHT_MODULE` 和 `CHROME_PATH` 指定：

```sh
node sites/console/tests/browser.cjs
node sites/login/tests/browser.cjs
```

## 操作与恢复

- 提交操作后记录 ID 和终态。连接中断时先核对原请求的结果，执行结果未知时不要自动重放。
- 终端连续五分钟没有输入输出时关闭。撤权或实例换代会使旧的访问授权失效。
- 文件预览按需读取来宾内容。检查共享存储时请确认实际文件系统类型，见[持久化练习](web-console-walkthrough.md)。
- 停止实验前核对实例归属和工作盘。只关闭本次实验的服务。

```sh
python3 scripts/console.py stop --state "$state"
python3 scripts/dev.py down --state "$state"
```
