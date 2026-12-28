# Hybridbox Web 控制台

[本地桥](../scripts/console.py)通过已登录的开发客户端访问控制面。Web SSO 部署使用独立的 [OIDC 网关](../internal/websso/server.go)。登录页和控制台共用控制台目录中的 `prefs.js`、`theme.css` 和 `favicon.svg`，不使用[入口页](../sites/landing/README.md)的样式。

## SSO 长会话

浏览器只保存随机的 `__Host-sbx-session`（`Secure`、`HttpOnly`、`SameSite=Lax`）。Go 网关处理 OIDC 回调、邀请确认、项目切换和退出。它按会话合并并发刷新，每次通过控制面复核当前项目和角色。Python 桥接收回环请求中的短期 ID 令牌、独立的桥端标识和项目，复核身份后创建临时 CLI 配置。桥端标识在令牌轮换和网关恢复时更换。刷新凭据仅由网关保管。

### 七天配置

在现有 `websso.json` 中加入或更新以下字段。示例使用固定七天期限，适用于单机 Linux 网关。

```json
{
  "session_ttl_seconds": 604800,
  "session_idle_ttl_seconds": 0,
  "session_store_path": "/var/lib/hybridbox/web-sessions/browser.bin",
  "session_store_key_file": "/etc/hybridbox/web-session.key"
}
```

- `session_ttl_seconds` 从登录时起计算，默认 3600，范围 60 至 2592000 秒。无刷新凭据时还受 ID 令牌期限约束。不支持 `offline_access` 的提供方可以设置 `disable_offline_access` 为 `true`。
- 如需空闲超时，可以把 `session_idle_ttl_seconds` 设为 60 至绝对期限之间的秒数。成功通过身份复核的页面和 API 请求（包括轮询）才会延长空闲期限。每累计空闲期限的十分之一或 60 秒（取较短值）更新快照和 Cookie，始终受登录时的绝对期限限制。终端和预览连接自身不延长浏览器会话。
- 两个存储字段同时省略时只保存在内存。启用时通过安全渠道预置独立、稳定的 32 字节原始随机密钥文件，权限 `0600`。密钥及其父目录须由 root 或网关用户拥有，父目录不能允许组或其他用户写入。密钥与快照分开管控，禁止放进仓库、命令行参数或日志。
- 两条路径都必须是无符号链接的绝对路径。任何允许所有用户写入的祖先目录都必须设置 sticky bit。快照专用目录由网关用户拥有，权限 `0700`，文件 `0600`。使用支持目录锁、原子替换和同步写入的本地文件系统。
- 在 `console-sso.json` 设 `session_ttl_seconds` 为 `604800`，并建议将 `session_runtime_dir` 设为 `/run/hybridbox-console-sessions`。预置由桥端用户拥有的专用 `0700` 内存目录，例如使用 systemd 的 `RuntimeDirectory` 和 `RuntimeDirectoryMode=0700`。桥端 CLI 的 `client.json` 包含短期 ID 令牌，权限 `0600`，有效期受该令牌限制。原有默认路径是状态目录下的 `console-sessions`。切换目录前先正常停止旧桥，确认旧缓存已清理。桥端重启后由网关下次请求重建缓存。

在 Dex 现有 `expiry` 中保留短 ID 令牌和其他设置，给刷新凭据设置明确的上限，保留每次轮换。确认 Dex 的存储跨重启保留。此策略作用于同一 Dex 的其他客户端，变更前需一并评估。参见 [Dex 令牌期限](https://dexidp.io/docs/configuration/tokens/)和 [GitHub 连接器](https://dexidp.io/docs/connectors/github/)。

```yaml
expiry:
  idTokens: 1h
  refreshTokens:
    validIfNotUsedFor: 168h
    absoluteLifetime: 168h
    disableRotation: false
```

### 重启与失效

网关在 ID 令牌到期前五分钟内或到期后的首次请求尝试续期。刷新成功后校验签名、签发方、受众、期限及原主体。授权永久失效时删除会话，API 返回 401。暂时无法刷新时，只有剩余寿命超过 30 秒的旧令牌可继续使用。若期限不足或旧令牌在请求途中到期，API 返回 503 并保留可续期会话。

若刷新成功后暂时无法获取 JWKS，网关保存待验证结果和轮换后的刷新凭据。下次验证时如已确认签名、签发方和受众正确，但待验证令牌已过期，网关使用新凭据再次续期。若提供方已消费授权但响应丢失，下一次交换可能被拒绝，此时需要重新登录。

网关最多保留 256 个会话。每个主体最多 16 个，同浏览器重复登录同一账号会替换原会话，超限时淘汰该主体最久未活跃的会话。桥端最多保留 512 个标识，为旧请求完成和新令牌生效期间的重叠留出空间。

AES-256-GCM 快照上限 32 MiB，每次原子替换。单个快照目录只允许一个网关进程，切换时需等旧进程释放锁。新进程取得独占锁后清理遗留的 `.session-*` 临时文件，恢复时剔除过期及超限条目，访问时重新校验实时权限。登录事务、预览授权和活动连接不会跨重启恢复。首次从纯内存模式切换时，现有用户需要重新登录。

快照认证失败会阻止启动。保留现场，核对密钥、来源、签发方、客户端及控制面配置。不要回放旧备份，旧数据可能含有已退出的会话和已轮换的凭据。若撤销或轮换无法写入，网关尝试删除过期快照并报告存储错误。删除也失败时，修复存储并隔离旧快照后再启动。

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
