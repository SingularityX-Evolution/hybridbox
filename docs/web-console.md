# Hybridbox Web 控制台

[本地桥](../scripts/console.py)通过已登录的开发客户端访问控制面。Web SSO 部署使用独立的 [OIDC 网关](../internal/websso/server.go)。登录页、控制台和[入口页](../sites/landing/README.md)共用品牌样式和图标。

## 本地实验室

在 Apple 芯片 Mac 上准备 Lima、构建产物与[镜像](../images/README.md)。将 `SBX_ENVIRONMENT` 指向 `scripts/prepare-mac.py` 生成的单个环境 JSON 文件。以下命令启动本地实验室，后续在控制台创建实例会分配实际的 VM 和磁盘。

```sh
state="$(TMPDIR=/private/tmp mktemp -d -t hybridbox)"
python3 scripts/dev.py up --state "$state" --environment "$SBX_ENVIRONMENT"
python3 scripts/console.py start --state "$state" --port 4180
```

使用命令输出的一次性链接打开浏览器。链接可建立本地会话，请勿分享。开发身份过期时，使用同一状态目录重新运行 `dev.py up`。Web 写请求校验来源和 CSRF。控制台可以查看节点、提交生命周期请求、连接终端和浏览授权目录。

## 操作与恢复

- 提交操作后记录 ID 和终态。连接中断时先核对原请求的结果，执行结果未知时不要自动重放。
- 终端连续五分钟没有输入输出时关闭。撤权或实例换代会使旧的访问授权失效。
- 文件预览按需读取来宾内容。检查共享存储时请确认实际文件系统类型，见[持久化练习](web-console-walkthrough.md)。
- 停止实验前核对实例归属和工作盘。只关闭本次实验的服务。

```sh
python3 scripts/console.py stop --state "$state"
python3 scripts/dev.py down --state "$state"
```
