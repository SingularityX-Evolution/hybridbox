# M1 多租户、原子配额、STUN 发现与纯 `int64` 计量

M1 将 Hybridbox 从单项目原型演进为完整的多租户与资源治理平台，覆盖四项核心能力：**多租户组织/项目目录**、**事务原子并发配额**、**可选边缘 STUN P2P 发现与认证 DERP 中继流量归属**、以及**纯 `int64` 权威资源计量账本**。

## 1. 多租户目录与注册模式

控制面在 Schema v2+ 中引入 `organizations`、`projects` 与 `memberships` 三张关系表（兼容 PostgreSQL 与 SQLite）：

- **组织（Organization）与项目（Project）**：项目归属于组织，是资源隔离、节点归属、共享和快照的硬权限边界；禁用组织或项目（`disabled = 1`）将同步阻断该范围内的操作下发、连接授权与快照传输。
- **角色模型**：项目内成员分为 `owner`、`operator` 与 `viewer`；根项目（启动参数 `--project` 指定）的活跃 `owner` 具备平台管理员权限，可管理跨项目配额与中继管理接口。
- **三种注册模式（`--registration-mode`）**：
  - `closed`（默认）：仅允许管理员显式添加成员；
  - `oidc-domain`：配合 `--registration-domains`，允许匹配 OIDC 域名白名单的已认证用户自助注册个人组织/项目；
  - `open`：允许任意通过 OIDC 校验的用户调用 `POST /v1/register` 自助开通个人工作空间。

### 常用 `hbx tenant` 命令

租户管理和计量校正需要 Linux 或 macOS 上的完整版 `hbx`。所有构建均可查询用量与账本。

`tenant orgs create` 需由根项目活跃 `owner`（平台管理员）执行；`tenant orgs create` 与 `tenant projects create` 会生成随机不透明 `id`（而非直接使用 `slug`），后续命令须使用响应返回的真实 `id`：

```sh
# 启用多租户目录后自助注册（oidc-domain / open 模式）
hbx tenant register

# 组织与项目管理（读取响应中的真实 id；创建组织需根项目 owner 权限）
hbx tenant orgs list
ORG_ID=$(hbx --json tenant orgs create --slug acme --name "Acme Lab" | jq -r .id)
PROJ_ID=$(hbx --json tenant projects create --org "$ORG_ID" --slug dev --name "Dev Sandboxes" | jq -r .id)
hbx tenant projects use --project "$PROJ_ID"

# 项目成员管理（针对上述已选中的活跃项目）
hbx tenant members list
hbx tenant members set --member bob --role operator
```

## 2. 事务原子并发配额

配额配置保存在 `quota_limits`，实时预占记录保存在 `quota_reservations`（按 `sandbox_id` 主键约束），所有检查与写入均在控制面单写者事务内原子执行，避免并发创建导致的超卖竞态：

- **三级作用域与语义（与 `internal/control/quota_impl.go` 一致）**：
  - `user`（限定在单个项目内，键为 `<project>/<sha256(subject)>`）：任一维度未显式设置或为 `0` 时，按字段回退继承服务端 `--default-max-*` 默认上限；
  - `project` 与 `org`：各自作为独立显式上限进行校验（对应字段为 `0` 表示该上级作用域未单独加严，而不回退继承服务端默认值）；
  - 准入时在单写者事务内按 `user` → `project` → `org` 依次校验共享消耗，身份查询接口展示各维度最严格的有效上限。
- **四个计算维度**（M2 另在 `snapshot_quota_limits` 扩展快照数量与容量维度）：
  - `max_active_sandboxes`
  - `max_active_vcpu`
  - `max_active_memory_mib`
  - `max_disk_gib`
- **生命周期绑定**：创建或启动前原子预占（`ReserveQuota`），沙箱确认停止、删除、失败或操作取消时幂等释放（`ReleaseQuota`）。

```sh
# 查看与更新配额
hbx tenant quotas get --scope project
hbx tenant quotas set --scope user --member bob \
  --max-sandboxes 4 --max-vcpu 8 --max-memory-mib 16384 --max-disk-gib 64
```

### 成员撤销与项目清理（独立步骤）

仅在不再需要成员访问或停用项目时执行清理；应先撤销成员权限，再停用项目（项目被禁用后不再允许作为活跃项目执行成员、配额或生命周期操作）：

```sh
hbx tenant members revoke --member bob
hbx tenant projects disable --project "$PROJ_ID"
```

## 3. Opt-in 边缘 STUN 发现与认证 DERP 流量归属

为了在 NAT 环境下降低延迟并准确归集跨节点中继带宽，`internal/transport/` 明确区分**无状态地址发现层**与**认证连接及计量层**：

- **边缘 STUN 地址发现层（`internal/transport/edge_stun.go`，无状态 RFC 5389 Binding）**：
  - 支持显式开启（Opt-in）UDP STUN 反射监听，仅响应 RFC 5389 Binding 请求以协助对端发现公网映射地址；STUN 协议本身不承载业务身份认证，真正的访问授权在后续建立 WireGuard/tailcat 隧道时由控制面签发的短期 Grant 强制校验；
  - 内置防放大与防洪保护：限制请求包大小（`<= 512` 字节）、固定小响应（`<= 44` 字节）、单源 IP 令牌桶限速（默认 `20 pps` / burst `40`）、全局限速（至少 `1000 pps`）、最大追踪源表上限（`16384`）与并发处理上限（`64`）；
  - 可观测快照 `STUNStats` 严格脱敏，不包含对端 IP、节点密钥或任何敏感凭据。
- **认证 DERP 边界字节计量（`internal/transport/edge_relay.go` & `relay_bytes_hook.go`）**：
  - 当直连不可达而回退至 `sbx-relay` 时，中继内嵌的 DERP 服务通过本机回环内部回调 `POST http://127.0.0.1:<ephemeral>/verify`（`FailOpen=false`）触发准入校验，由回调向控制面发起 **`POST /v1/relay-admission`** 核验节点公钥放行后，在已认证 `PeerKey` 边界精确统计上下行字节；
  - 按时间窗口（默认 `30s`）封装为不可变 `RelayUsageReport`（带唯一 `ReportID`、`WindowStart`、`WindowEnd`、`BytesUp`、`BytesDown`），异步重试投递至控制面并在优雅退出时执行有界排空（drain），确保单份报告只入账一次、绝不重复累计。

## 4. 纯 `int64` 权威资源计量账本

Hybridbox 的资源计量严格采用**纯 `int64` 精确整数单位**，拒绝浮点累加误差，仅作为权威的资源用量事实源，供团队容量治理、审计与外部系统按需对接，不绑定任何外部换算体系。

### 数据表与计量维度

| 数据表 | 核心职责 |
| --- | --- |
| `metering_windows` | 以 `(sandbox_id, generation, boot_id)` 唯一约束记录沙箱运行窗；仅在沙箱确认 `running + ready` 后开启，在 `stopped`/`deleted`/`failed` 时关闭，支持心跳周期推进（tick） |
| `metering_ledger` | 只追加（append-only）权威明细账本，通过 `idem_key` 唯一约束保证绝对幂等，自带溢出保护（`checkedAddInt64`） |
| `metering_balances` | 按 `(scope_kind, scope_id, metric_kind)` 维护聚合余额快照，加速汇总查询 |

支持的 5 类精确 `int64` 计量维度（`protocol.MetricKind`）：

1. `vcpu_seconds`（虚拟 CPU 秒）
2. `memory_mib_seconds`（内存 MiB·秒）
3. `relay_bytes`（经认证 DERP 中继转发字节）
4. `storage_mib_seconds`（M2 扩展：存储/快照占用 MiB·秒）
5. `gpu_seconds`（预留 GPU 秒）

展示层仅在响应汇总 `MeteringSummary` 时通过定点缩放生成可读展示字符串（`cpu_hours_display`、`memory_gb_hours_display`、`gpu_hours_display`），底层持久化与运算全程保持纯 `int64`。

### 查询与管理员校正命令

```sh
# 用户与项目成员查询汇总与明细
hbx metering summary --scope project
hbx metering summary --scope sandbox --scope-id sb-example \
  --from 2026-12-01T00:00:00Z --to 2026-12-22T00:00:00Z
hbx metering ledger --metric relay_bytes --limit 100

# 平台管理员写入幂等校正分录（完整版）
hbx metering adjust --metric vcpu_seconds --delta -3600 \
  --idempotency-key adj-20261222-01 --sandbox sb-example --reason "node outage correction"
```

## 相关文档

- [M1 创建者出口分离](m1-creator-egress.md)
- [M2 CoW 磁盘、预热池与跨平台加密快照](m2-cow-warmpool-snapshots.md)
- [Hybridbox 架构总览](hybridbox-architecture.md)
