# 服务安装模板

这些文件只作为管理员审阅后的安装输入。构建和验证脚本不会复制文件到系统目录，不会执行 `launchctl bootstrap`、`systemctl enable` 或修改 sudoers。当前 Mac 的检查是模板语法检查；它不证明 Linux 服务部署已验收。

## macOS 用户服务

使用 `launchd/*.plist`，把所有 `/ABS/...`、OIDC issuer、项目、成员 subject 和证书 DNS 名换成真实配置。路径必须为绝对路径，launchd 不展开 `~`。先准备仅当前用户可读的状态目录、日志目录、已登记的 `node.json` 和环境白名单。运行目录使用足够短的路径，例如用户专用的 `/private/tmp/sbx-<uid>/vz`，避免 Unix socket 路径超长；若放在临时目录，需要另外制定重启后的持久化安排。

将 `bin/darwin-arm64/hbx` 和 `bin/linux-arm64/sbx-guest-helper` 放入同一个版本目录，后者命名为模板使用的 `sbx-guest-helper-linux-arm64`。`--juicefs` 指向固定版本的官方 Linux ARM64 **tar.gz 归档**，Agent 验证归档摘要和 ELF 架构后交付 guest 安装；此参数不能传解压的二进制。Lima 固定 2.2.1，模板 PATH 只用于找到已存在的 limactl，不安装或升级 Homebrew。

检查修改后的文件：

```sh
plutil -lint /absolute/path/sh.hybridbox.control.plist
plutil -lint /absolute/path/sh.hybridbox.agent.plist
```

在用户自行安装时，把配置放在其 `~/Library/LaunchAgents` 中，再使用 `launchctl bootstrap gui/<uid> /absolute/path/file.plist`。卸载使用同一 domain 和文件的 `launchctl bootout`；这是服务管理操作，不负责 VM 停机。Agent 模板的 `AbandonProcessGroup=true` 保留 VMM 子进程，避免 Agent 重启等同于突然断电；它不代替运行时资源清理。该行为依据当前宿主 `man launchd.plist`。

## Linux systemd

准备独立的 `sbx-control`、`sbx-agent` 和 VMM 服务用户。版本目录建议为 `/opt/hybridbox/releases/<release>`，`current` 指向已验签/校验的版本。控制面和节点服务都使用版本目录中的完整版 `hbx`。请保留既有服务账号和状态目录。JuiceFS、Firecracker 和 jailer 的固定版本及镜像配方见 [images/README.md](../images/README.md)。

控制面：

- 将 `control.env.example` 的公开配置填入 `/etc/hybridbox/control.env`；密钥、Token 不进入环境文件。
- 控制面状态目录由 `StateDirectory` 创建，属 `sbx-control`、权限 0700。OIDC issuer/client/project 必须与持久化的信任域一致。
- 绑定非 loopback 接口时，显式配置防火墙和首次签发证书所需的 `SBX_TLS_NAMES`。现有证书不会因为修改参数而自动轮换。

节点：

- 在 `/var/lib/hybridbox/node` 完成一次性登记，保存设备私钥、CA、授权验签公钥和 Agent 日志。该目录属 `sbx-agent`、权限 0700；不要复制另一节点的设备身份。
- `/etc/hybridbox/environments.json` 是 `Environment` JSON 数组。镜像和 kernel 均在 root 拥有且不可由组或其他用户写入的镜像目录；每个条目必须带输出文件 SHA256。
- 模板中的 `juicefs-1.3.1-linux-native.tar.gz` 是管理员暂存的官方归档，按宿主与 guest 的相同架构选择 ARM64 或 AMD64 发布包并核对固定 SHA256。它不是 JuiceFS 可执行文件。
- 将 `host-helper.json.example` 中的 UID/GID 改为实际专用账号。`agent_uid` 是 `sbx-agent` 的 UID。配置、helper、Firecracker、jailer 及其祖先路径须 root 拥有，不能使用可写路径或符号链接。
- 初始创建独立的 `/var/lib/hybridbox/firecracker` 和 `/var/lib/hybridbox/images`。仅允许 helper 管理自己的实例、磁盘、namespace、TAP 和 nftables 表。
- `sbx-host-helper.sudoers.example` 仅允许无参数调用固定 helper；通过 JSON stdin 请求固定生命周期动作。管理员安装前运行 `visudo -cf` 验证，勿授权通用 shell、ip、nft、jailer 或任意 helper 参数。

Agent 模板使用 `KillMode=process`，使服务重启不会杀死仍在运行的 microVM。这个设置刻意让 VM 生命周期独立于 Agent 服务；因此退出/禁用 Agent 之后仍可能有 VM 使用资源。退役前通过 `hbx stop ... --wait` 停止所有已登记实例，再关闭 Agent 并核对实际 VMM。普通 systemd 服务不宜照搬这个设置。[systemd KillMode 文档](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html)

Agent 不能设置 `NoNewPrivileges=true`、`PrivateUsers=true` 或随意加入 mount namespace 隔离，否则会阻止限定 sudo helper 或破坏持久 netns。guest 外的网络策略由 root helper 在每个 VM 的独立 network namespace 中实现，不依赖 Agent 服务沙箱。安装模板之后应在目标 Linux 上执行 `systemd-analyze verify`，再按当地服务管理流程加载；本仓库不会自动执行这些步骤。

## 网络和日志

默认严格模式的 VM 不可直接访问宿主或公网。已登记服务通过授权的 tailcat 流访问；远端 JuiceFS 使用节点批准的固定端点转发路径。更改服务模板不会自动放开 guest 出网。`sbx-relay` 目前是 loopback 开发测试入口，不提供生产公网 relay 部署模板。

日志文件必须与状态目录同样受权限保护并安排轮转。API Key 和存储凭证通过引用及 guest 临时文件交付，不应出现在 `ExecStart`、plist 参数、镜像、git 或普通日志。

### 工作负载与网络策略

- Agent 接受 `--max-vcpu-per-vm`、`--max-memory-mib-per-vm` 和 `--max-disk-gib-per-vm`。节点配额文件与 Firecracker 的 root 管理配置也接受对应的 JSON 字段。Firecracker 的 `limits` 对象可配置聚合配额。运行时在创建和启动的锁内同时核对物理容量、管理员配额和工作盘空间。
- Firecracker 的 `l4_allowlist` 接受 IPv4 字面量和 TCP 端口。需要路由的策略要求宿主机已经启用 `net.ipv4.ip_forward`，并允许所需的转发流量通过宿主机现有防火墙。私网 TCP 可用精确条目批准。Firecracker 的 `vsock_endpoints` 由 root 管理，将端点 key 映射到 Unix socket 绝对路径。应用 owner 需给 Firecracker 专用 UID/GID 连接权限。Guest 通过 vsock host CID 2 和登记端口连接。已挂载的 socket inode 在 VM 重启后重新绑定。
- Mac 的 `l4_allowlist` 通过 per-VM HTTP CONNECT 代理放行明确的 IP 和端口，应用需要使用代理。Mac agent 的 `--vsock-endpoints` 指向权限为 `0600` 的 key 到 Unix socket 路径 JSON 文件。登记的端口绑定 guest loopback，经 Lima 的 SSH over vsock 管理连接转发。Guest 代理保留端口 3128。
- 受管进程运行于 Linux guest 的 systemd 单元中，使用 `sbx` 用户，支持 `never` 和 `on-failure`。设定的 secret 文件由 guest helper 写到 `/run/sbx-secrets` tmpfs 下并设置为 `0400`。OOM 状态来自 systemd 对进程 cgroup 的观测。
- `--workload-ttl-seconds` 默认为 900，单张证书最长 3600 秒。证书为 Ed25519 客户端证书，包含 sandbox SPIFFE URI 和 `urn:hybridbox:workload:<base64url>` URI。后者解码为包含 `labels` 和 `instance` 的 JSON。Agent 通过 mTLS 设备通道领取证书和私钥，并在 guest 的 `/run/sbx-secrets/mtls` 安装。网关应从 `GET /v1/pki/workload-ca` 获取 CA 并检查 `GET /v1/pki/revocations?format=crl` 或 JSON 吊销清单。

控制面将信任域、CA 名称、URN 前缀和密钥派生前缀与 CA 公钥摘要绑定在 `workload_pki_identity` 中。已有状态必须保持 `--workload-trust-domain`、`--workload-ca-cn`、`--workload-urn-prefix`、`--workload-key-prefix` 一致。迁移时同时核对节点配置路径、服务标签、运行时状态标记和镜像中的沙箱 ID 路径。先在隔离环境验证备份恢复。
