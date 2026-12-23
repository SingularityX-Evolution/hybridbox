# Hybridbox 核心与扩展接口

控制面负责授权、签发与吊销、资源所有权和幂等日志。部署方通过 `--issuer`、`--client-id`、`--project`、`--members-file` 和 `--database-config` 提供环境配置。身份提供方管理、镜像构建流水线和凭据管理由各自部署维护。

## 身份和证书

`labels` 允许 1–32 个公开声明。键为 1–63 字节，以 ASCII 小写字母或数字开头，其余可含 ASCII 小写字母、数字、点、下划线、斜杠和连字符。通用值为 1–128 字节可打印 UTF-8，不能全为空白。标签来自请求方，不能单独作为授权依据，也不能放密钥。

请求只接受 `labels`、`instance` 和 `ttl_seconds`。证书绑定省略 TTL，缺省 `instance` 取沙箱 ID。绑定 JSON 在转义、填入实例名后、base64url 编码前最多 4096 字节。

| `hbx control serve` 参数 | 默认值 | 用途 |
| --- | --- | --- |
| `--workload-trust-domain` | `hybridbox` | `spiffe://<domain>/<project>/sandbox/<id>` |
| `--workload-ca-cn` | `Hybridbox workload CA` | 工作负载 CA 的 CN |
| `--workload-urn-prefix` | `urn:hybridbox:workload:` | 后接绑定 JSON 的无填充 base64url 编码 |
| `--workload-key-prefix` | `hybridbox/workload/v1/` | 派生 CA、序列号、管理封装与幂等密钥 |

## 信任配置与网关轮换

控制面启动时将派生 CA 公钥（DER SubjectPublicKeyInfo）的 SHA-256、信任域、CA CN 和 URN 前缀绑定到 `settings.workload_pki_identity`。只要存在 `workload-credential` 或 `managed-process` 记录，配置漂移即拒绝启动。没有绑定的旧库如有上述记录，仅可用表中四项默认配置首次绑定。启动失败时恢复原配置和密钥，保留记录和绑定以供核查。

变更 CA CN 或 SPIFFE 信任域须联动网关轮换。先在独立状态环境准备新 CA 和签发配置，协调网关更新可信 CA、签发者匹配、SPIFFE 域、URN 校验规则和吊销源。验证新证书后迁移工作负载，待旧证书全部过期或吊销并确认旧流量已退出后，再撤销旧信任。仅改信任域不会生成新密钥。

## 远端计算

默认没有已注册的提供方。自定义服务端在 `Config.RemoteFactories` 中注册工厂，并设置 `Config.RemoteProvider`。每次启动或恢复都创建新实例。适配器实现 [RemoteProvider](../../internal/control/remote.go)，共享 [请求、响应和错误类型](../../internal/control/remote_types.go)。Go 的 `internal` 可见性规则适用。进程外客户端通过 `/v1/remote/*` 访问控制面。

`Name`、`Origin`、`Fingerprint` 必须稳定且不含明文凭证。控制面在启动时缓存这三项，`Origin` 限 HTTP(S) 源地址，禁止用户信息、非根路径、查询和片段。已有远端资源或操作后，任一项变化都会拒绝重新绑定。适配器负责验证上游响应、清理错误内容，按控制面操作 ID 对创建和动作去重，至少覆盖六天重放窗口。执行结果未知时返回 `ProviderRequestError{Unknown:true}`，禁止自动重试执行。
