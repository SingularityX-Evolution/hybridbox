# M1 创建者出口分离（Creator-Side Egress）

Hybridbox 默认隔离沙箱直连公网。当开发任务或 AI Agent 需要访问外部网络（例如拉取依赖、调用外部 API，或经由创建者本机代理如 Clash 访问特定网络）时，M1 提供**创建者侧出口分离**能力：沙箱出网流量不走计算节点宿主网络，而是经由授权加密隧道回流至创建者本机运行的 `hbx daemon`，由创建者本机直连或转发至其私有上游代理。

新建和恢复必须显式选择出口。平台中继、离线模式及本地订阅配置见[操作指南](egress-choice.md)。

相关基础代理机制见 [Sandbox 受控出网](controlled-egress.md)。

## 架构与数据流

```mermaid
flowchart LR
    Guest["Linux Guest<br/>127.0.0.1:3128"] -->|SSH 反向转发| Agent["Compute Node (hbx agent)<br/>仅持有短期 egress grant"]
    Agent <-->|授权 tailcat / DERP 隧道| Daemon["Creator Workstation (hbx daemon)<br/>role=egress-only, compute_quota=0"]
    Daemon -->|私有上游文件| Upstream["Direct 或本机上游代理<br/>Clash / HTTP / HTTPS / SOCKS5"]
    Daemon -.->|200ms 心跳 / 650ms 租约超时| Control["Control Plane (hbx control)"]
    Control -.->|Grant 签发与撤销| Agent
```

## 核心设计不变量

### 1. 纯出口节点角色（`egress-only`）

`hbx daemon` 使用已登录用户的 OIDC 凭据向控制面注册一个逻辑上的 `egress-only` 节点（`protocol.NodeRoleEgressOnly`），且强制 `compute_quota = 0`：

- 控制面严禁向 `egress-only` 节点调度任何计算沙箱；
- 只有该出口节点的同一项目、同一所有者（`n.Owner == sandbox.Owner`）且非项目共享节点时，才允许将沙箱的 `NetworkPolicy.EgressMode` 绑定为 `creator`；
- 计算节点（`SourceNodeID`）与出口节点（`TargetNodeID`）不得为同一节点，且不支持在 `TrustedLab` 实例上混用。

### 2. 上游代理凭据绝对本地隔离

`hbx daemon` 通过 `--upstream-file` 读取私有文件（POSIX 要求 `0600` 普通文件，最大 4096 字节），支持以下上游形式：

- `direct`（省略 `--upstream-file` 时的默认行为，由创建者本机直接出网）
- `http://[user:pass@]host:port`
- `https://[user:pass@]host:port`
- `socks5://[user:pass@]host:port` / `socks5h://[user:pass@]host:port`（兼容本机 Clash / 常见代理客户端）

**零凭据外泄红线**：

- 内存中的 `egress.Upstream` 不提供任何可序列化 URL 或凭据字段，`String()` / `GoString()` 仅返回代理类型（`direct`/`http`/`https`/`socks5`）；
- 上报控制面的 `Registration` 与 `EgressTunnelStatus` 仅允许白名单状态码与 `proxy_kind`，严禁回传上游地址、用户名密码、原始代理错误文本或请求路径；
- 审计事件 `egress.Event` 严格剥离凭据、请求头、查询串与上游错误详情；
- 解析与拨号阶段执行私网/回环/链路本地/云元数据地址保护；配置自定义上游代理时，上游代理本身同样应当在 DNS 解析后强制执行公网目标 ACL。

### 3. `< 1s` Fail-Closed 快速断流

为了确保创建者合盖、离线、撤销权限或切换代理后沙箱出网在 **1 秒内**彻底阻断，`internal/egress/daemon.go` 与 `internal/control/egress_hook.go` 实施多重强约束：

| 参数 / 机制 | 数值 / 行为 | 作用 |
| --- | --- | --- |
| `HeartbeatInterval` | `200ms` | `hbx daemon` 高频向控制面续租出口会话 |
| `NodeTimeout` | `650ms` | 超过 `650ms` 未续租即判定出口节点离线，拒绝新 Grant 与复核 |
| `checkTimeout` | 出口端 `400ms`，计算端 `240ms` | 两端每 `150ms` 独立复核 `/v1/egress/grants/check`，失败即关流。数据帧心跳为 `80ms`，读写期限为 `250ms` |
| `TargetLeaseEpoch` | 单调递增租约纪元 | `hbx daemon` 重启或断连后纪元推进，旧 Grant 立即失效 |
| 单连接绑定 | `sandbox_id` + `generation` + `SourcePeerKey` | 沙箱停止、撤权或代际变更后立即关闭活跃隧道 |

普通 creator 首次注册前拒绝准入。已就绪的 creator 遇到明确的瞬态心跳故障时，立即撤销本代、停止监听并关闭所有流。等旧引擎和处理程序退出后，最多退避查询目录 6 次。只有签名公钥连续、节点身份和角色匹配且控制面明确返回 `disconnected` 时，才用新实例标识注册一次。首次注册失败、恢复注册结果不确定、明确拒绝、受管节点或停止信号均不会触发重试。离线时段不计入升级所需的空闲时间。

需要分段排查时，仅给待测进程设置 `HBX_DIAGNOSTICS=1`。默认关闭。命令退出时在标准错误输出本地 JSON，保留最近 512 条事件和首次失败前后至多 256 条事件。强杀不会刷新窗口。`StartUS`、`EndUS` 为进程内相对微秒，`RemainingUS` 为剩余预算，`Value` 按阶段表示 HTTP 状态类别、空闲微秒、字节数或重发次数。不同进程的时钟不可直接相减。诊断不上传，不记录目标、请求内容或原始错误。遇到 `outcome=unknown` 的 exec 禁止自动重放。

### 4. Firecracker Host NAT 防旁路

在 Linux Firecracker 节点上，`AllowPublicInternet` 与 `L4Allowlist` 会直接转换为宿主 `nftables`/NAT 规则，早于来宾代理生效。为杜绝创建者出口模式被宿主直连旁路，`internal/control/egress_hook.go` 强制校检：

- 非 `mac-vz` 运行时（即 Firecracker/KVM）在 `EgressMode == creator` 时，若请求同时携带 `AllowPublicInternet == true` 或非空 `L4Allowlist`，控制面直接返回 `400 unsafe_egress` 拒绝准入。

## 使用指南

1. 准备仅本机可读的上游配置文件（例如指向本机运行的代理端口，或写入 `direct`）：

```sh
install -d -m 700 ~/.hybridbox
printf 'socks5h://127.0.0.1:7890\n' > ~/.hybridbox/upstream.txt
chmod 600 ~/.hybridbox/upstream.txt
```

2. 在创建者工作站启动 `hbx daemon`（支持 macOS、Linux 与 Windows）：

```sh
hbx --config .hbx/client.json daemon \
  --node creator-mac \
  --derp-map https://relay.example.com/derpmap.json \
  --upstream-file ~/.hybridbox/upstream.txt
```

3. 在 Linux 和 Mac 上使用 `hbx create dev --egress creator --egress-node creator-mac`，对应 `proxy_public_web: true`。在网络策略中指定 `egress_mode: "creator"` 与 `egress_node_id: "creator-mac"`。沙箱内的 HTTP/HTTPS 客户端通过 `127.0.0.1:3128` 经由加密隧道透明使用创建者出口；当 `hbx daemon` 退出或撤销授权时，活跃连接在 `<1s` 内关闭，且沙箱无法绕过至计算节点公网。

## 相关文档

- [Sandbox 受控出网（宿主代理模式）](controlled-egress.md)
- [M1 多租户、原子配额与纯 int64 计量](m1-multi-tenant-metering.md)
- [Hybridbox 架构总览](hybridbox-architecture.md)
