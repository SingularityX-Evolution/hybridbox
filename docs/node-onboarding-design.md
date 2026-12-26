# 计算节点接入

设备登记将节点密钥绑定到项目。节点还需可用的运行时、允许的镜像、容量和连接路径，才能承载实例。

## 两种入口

- 使用[命令行](../cmd/hbx/README.md)生成一次性登记许可，经标准输入传给 `hbx node join`。设备私钥仅保存在目标节点。
- 已配置 Web 配对和签名发布包时，可在 Apple 芯片 Mac 使用 `hbx node connect --server https://sandbox.example.com --pair PAIR_ID`。将示例地址与配对 ID 替换为控制台提供的值。首次下载使用受信任的 HTTPS，核对批准的版本和摘要。

## 配对与服务

在 Linux 或 macOS 上使用完整版 `hbx` 执行节点命令。打包 macOS 节点时，使用新的版本号重新生成签名清单和安装脚本。清单中的 CLI 组件名为 `hbx`，下载路径为 `/downloads/hbx-darwin-arm64`。服务配置中的程序路径须指向同一版本目录下的 `hbx`。新装节点默认使用 `~/.hbx-node`。如果新目录不存在，安装脚本和节点命令会沿用含有 `installation.json` 或 `node.json` 的 `~/.sbx-node`，保留原设备密钥和运行中实例的路径。不要混用旧版清单和新版安装程序。

基础发布包无需外部 FUSE 存储。需要 JuiceFS 挂载时，打包方可显式提供 `--juicefs`（macOS）或对应的 `--linux-amd64-juicefs`、`--linux-arm64-juicefs` 归档，打包工具会核对项目固定的 SHA-256。

[配对协议](../internal/protocol/onboarding.go)将会话、尝试和挑战值绑定到签名。用户在可信会话中确认目标设备，节点完成登记后保存设备证书与信任根。[发布包处理](../internal/onboarding/release.go)负责组件验证和安装。配对链接、一次性令牌和私钥应仅在授权设备间传递。

[节点服务](../internal/onboarding/service.go)使用独立状态目录。macOS 用户服务采用 `sh.hybridbox.` 前缀。Linux 请按[部署模板](../deploy/README.md)配置服务用户和受限 helper。

## Doctor

登记前运行 `hbx doctor`，检查当前文件系统的默认磁盘预留量、宿主环境和已配置控制面的 `/healthz`。安装后运行 `hbx node doctor [--state DIR]`，检查安装记录、用户服务、`node.json`（普通文件，权限 `0600`）、状态目录所在磁盘的配置预留量和设备身份请求 `/v1/nodes/self`。缺少安装记录或配置无效时，先修复报告中的问题，再重新检查。完整节点信息仍可用 `hbx --json node status` 查看。

Linux 检查 `/dev/kvm` 字符设备和宿主 helper。默认路径下找不到 Jailer 或当前 PATH 中找不到 `nft` 时给出警告，因为 helper 的配置可能不同。macOS 检查 Apple 芯片、Lima、硬件虚拟化与宿主隔离。未登录（未显式指定配置）和前台运行时未启动用户服务只产生警告。

`hbx --json doctor` 和 `hbx node doctor --json` 都向标准输出写入一个 JSON 对象。两个命令均支持前置或后置 `--json`。

| 字段 | 含义 |
| --- | --- |
| `platform` | 字符串，格式为 `GOOS/GOARCH` |
| `read_only`、`vm_runtime_tested` | 分别为 `true`、`false`。检查不会启动 VM，不能替代硬件验收 |
| `ready` | 布尔值。没有 `fail` 时为 `true`，退出码为 0。存在 `fail` 时为 `false`，输出后以 1 退出 |
| `checks` | 数组，每项均含四个字符串字段：检查名 `name`、结果 `status`（`pass`、`warn`、`fail`）、说明 `detail` 和处理建议 `hint`（通过时为空） |

自动化请按 `name` 和 `status` 判断。检查项取决于平台和可用配置，请勿依赖顺序或解析说明文字。

## 上线前检查

1. 使用 `hbx --json nodes` 核对设备 ID、架构、租约与容量。
2. 用批准镜像创建隔离实例，确认运行时与 guest 都就绪。
3. 分别验证终端、必需挂载和授权服务。按[网络策略](controlled-egress.md)核对保护地址。
4. 在独立测试节点验证撤权。处理离线节点前先核实原状态目录与运行时，避免重复登记。
