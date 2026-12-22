# Hybridbox 架构

Hybridbox 由统一控制面、授权传输层（可选边缘 STUN 发现 + 认证 DERP 中继）、跨平台纯客户端 `hbx`、运维全功能 `sbx` 与计算节点 Agent 组成。控制面维护多租户组织/项目、权限、原子配额、纯 `int64` 计量账本、Schema v3 快照目录与异步操作日志；节点 Agent 维护隔离运行时（Apple Silicon Lima/VZ 与 Linux Firecracker/KVM）、来宾连接与工作盘，并通过可插拔 M2 钩子接入 CoW 磁盘、单向预热池与 Type A 加密快照模块（未接线时：Agent 未配置预热池默认静默返回 `nil`，占位 CLI 返回本地错误；经统一身份认证与项目选择后，控制面快照路由返回 `501 snapshots_unavailable`，预热池路由额外要求 `owner`/`operator` 角色、权限不足先返回 `403` 否则返回 `501 warm_pool_unavailable`，带 `--from-snapshot` 创建在恢复预留阶段返回 `400 snapshots_unavailable`）。

```mermaid
flowchart TB
  User["hbx / sbx / Web"] -->|OIDC| Identity["身份提供方"]
  User -->|HTTPS| Control["控制面 (Schema v3)"]
  Control --> DB[("SQLite / PostgreSQL / MySQL")]
  Control -.->|15m 预签名票据| CAS[("S3 兼容快照对象存储")]
  Node["计算节点 Agent"] -->|设备 mTLS| Control
  Daemon["创建者出口 hbx daemon"] -->|200ms 心跳| Control
  User <-->|短期授权 · STUN P2P / DERP| Relay["sbx-relay (计量)"]
  Relay <--> Node
  Node <-->|创建者出口隧道| Daemon
  Node --> Mac["Lima / VZ (APFS clonefile)"]
  Node --> Linux["Host helper / Firecracker (RO RootFS + Delta)"]
  Mac --> VM["Linux guest"]
  Linux --> VM
  VM --> Work[("工作盘 /workspace")]
  VM --> Secrets[("RAM tmpfs /run/sbx-secrets")]
  VM --> Data[("可选数据挂载")]
```

## 一次创建请求

1. [CLI](../cmd/sbx/README.md) 或纯客户端 `hbx` 提交目标项目、节点、镜像、资源规格、可选网络出口模式、可选 `--from-snapshot` 与幂等键。控制面在单写者事务内核对身份、项目成员角色、镜像白名单、出口策略与原子配额。
2. [生命周期处理](../internal/control/lifecycle.go) 记录请求摘要、实例与异步操作；同一幂等键携带不同参数会被拒绝。
3. [节点](../internal/agent) 保存意图；当节点启用 M2 预热池/CoW/快照模块时，优先尝试从单向预热池认领空白 VM，未命中则走 CoW 磁盘冷启动，并按短期预签名票据解密验签还原 `/workspace`（未接线 M2 快照管理器时，带 `--from-snapshot` 的创建请求由控制面恢复预留阶段返回 `400 snapshots_unavailable`）。就绪要求运行时、来宾身份、工作盘与必需挂载均正常。
4. 控制面根据操作 ID、修订号与 generation 合并观测结果，仅在实例确认 `running + ready` 后开启纯 `int64` 资源计量窗。客户端轮询操作终态，避免在回包丢失后重复创建。

## 连接、出口与数据边界

- **连接与共享**：节点使用独立设备证书。短期连接授权绑定用户、实例、代际与用途，节点主动复核权限并在撤权后关闭活跃连接。详见[共享规则](sandbox-sharing.md)与[授权缓存](control-authorization-cache.md)。
- **受控出网与创建者出口**：默认离线；支持宿主侧受控代理（[controlled-egress.md](controlled-egress.md)）与创建者工作站出口分离（[m1-creator-egress.md](m1-creator-egress.md)），后者通过 `hbx daemon` 实现 `<1s` Fail-Closed 且上游代理凭据零外泄。
- **多租户与纯 `int64` 计量**：支持组织/项目隔离、三种注册模式、原子并发配额、可选边缘 STUN 发现与认证 DERP 字节计量。详见 [m1-multi-tenant-metering.md](m1-multi-tenant-metering.md)。
- **工作盘、CoW、预热池与加密快照**：工作盘与计算实例分离；`/run/sbx-secrets`（`0711`）物理强制为 RAM-only `tmpfs`；M2 契约与实现模块提供 CoW、单向预热池与 Type A 加密快照（Canonical File-Tree + FastCDC + AEAD 信封加密）。详见 [m2-cow-warmpool-snapshots.md](m2-cow-warmpool-snapshots.md) 与 [只读宿主数据集](host-readonly-storage.md)。

## 部署与安全边界

控制进程使用单写模式。备份应覆盖控制库（Schema v3 支持可移植导出与校验）、签名密钥、快照 KEK、节点运行时状态与工作盘，恢复时重新核对备份后的授权变化。普通虚拟化无法防御恶意宿主机读取运行中来宾内存或已解密工作盘明文，高敏任务应运行在受控节点池。

参见[服务模板](../deploy/README.md)、[镜像指南](../images/README.md)、[Firecracker 限额](../internal/runtime/firecracker/README.md)与[扩展接口](architecture/core-enterprise-boundary.md)。
