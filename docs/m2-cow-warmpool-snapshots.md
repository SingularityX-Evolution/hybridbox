# M2 CoW 磁盘、单向预热池与 Type A 跨平台加密工作盘快照

M2 在不引入同构硬件绑定和内存快照熵池风险的前提下，将沙箱创建从全量拷贝数 GiB 系统盘的冷启动路径优化为秒级体验，同时交付**跨平台（Linux Firecracker <-> macOS Mac VZ）**、**跨架构（`amd64` <-> `arm64`）**、**端到端加密**的 Type A 工作盘快照与一键克隆能力。

> **契约冻结与激活边界说明（对照冻结基线代码）**：
> 1. **分期边界**：M2 专注 CoW 磁盘、单向一次性预热池与 **Type A 加密工作盘快照**（跨平台通用）。绑定同构 CPU 的 Firecracker 含内存运行态快照（`vmstate` + `mem_file` / UFFD，Type B）属于后续专项里程碑范围，不在 M2 引入。
> 2. **未接线模块的四类实际行为**：
>    - **本地占位 CLI（`cmd/hbx/m2_hooks.go` / `cmd/sbx/m2_hooks.go`）**：在未链接 M2-A/M2-B 模块时，`hbx/sbx snapshot` 与 `sbx node warm-pool` 返回本地错误 `command unavailable in this build`；
>    - **控制面 HTTP 路由（`internal/control/m2_hooks.go`）**：`/v1/nodes/{id}/warm-pool` 会先校验角色（非 `owner`/`operator` 返回 `403 forbidden`），未接线实现时返回 `501 warm_pool_unavailable`；`/v1/snapshots*` 与 `/v1/sandboxes/{id}/snapshots` 返回 `501 snapshots_unavailable`；
>    - **快照恢复创建（`internal/control/lifecycle.go` -> `ReserveRestore`）**：`create --from-snapshot` 已在冻结契约 CLI 落地；未接线快照管理器时，控制面在恢复预留阶段返回 **`400 snapshots_unavailable`**（`snapshot restore unavailable`）；
>    - **节点 Agent 默认行为（`internal/agent/m2_hooks.go`）**：未配置 `--warm-pool-config` 时静默无操作返回 `nil`；仅当显式请求当前运行时不支持的 M2 能力时返回错误。
> 3. **规划 CLI 边界**：`hbx/sbx create --from-snapshot "$SNAPSHOT_ID"` 已在当前冻结契约生效；下文展示的 `hbx/sbx snapshot ...` 与 `sbx node warm-pool ...` 为 M2-A/M2-B 规划命令接口，待合并对应实现模块并配置服务端 `--snapshot-store-*` / `--snapshot-kek-path` 及节点 `--warm-pool-config` / `--cow-mode` 后生效。

## 总体架构

```mermaid
flowchart TB
    Client["hbx / sbx (macOS · Linux · Windows)<br/>hbx snapshot create/list/get/delete<br/>hbx create --from-snapshot ID"] -->|HTTPS + OIDC| Control["Control Plane (Schema v3)<br/>Snapshot Registry · Chunk Refcount GC<br/>Snapshot Quota · WarmPool Status"]
    Control --> DB[("SQLite / PostgreSQL / MySQL")]
    Control -.->|15m Presigned Ticket| Store[("S3-Compatible Object Store<br/>Project-Scoped AEAD CAS Chunks")]

    subgraph Node["Compute Node (sbx agent)"]
        CoW["CoW Disk Layer<br/>Linux: RO RootFS + Bounded Delta + Seed<br/>(Optional XFS FICLONE)<br/>macOS: APFS clonefile(2)"]
        Pool["One-Way Single-Use Warm Pool<br/>Zero-Tenant Offline Blank VMs<br/>Strict No-Recycle on Release"]
        Snap["Type A Snapshot Engine<br/>/workspace File-Tree -> FastCDC<br/>zstd + AES-256-GCM + Ed25519"]
    end

    Node -->|Device mTLS| Control
    Snap <-->|Encrypted Chunks| Store
```

## 1. 跨平台 CoW 磁盘与免 `debugfs` 启动

节点代理通过 `sbx agent --cow-mode <auto|overlay-ro|reflink|copy>`（`protocol.CoWMode`）显式控制磁盘策略，同时严格保留 M0-A 宿主安全与非稀疏防写爆红线：

### Linux Firecracker（默认通用 `overlay-ro` + 可选 XFS `reflink`）

- **只读共享基镜像（`/drives/rootfs`, `is_read_only: true`）**：同一宿主机上使用相同已校验黄金镜像的沙箱共享同一只读镜像与宿主机 Page Cache，消除数 GiB 全量字节拷贝。
- **有界预分配可写增量层（`/drives/overlay`）**：每个沙箱分配定长、经实分配（`fallocate`）的增量盘，由 guest 早期引导通过内核 `overlayfs` 拼装可写根文件系统。即使来宾向 `/` 狂写，也受单盘硬容量与 cgroup v2 `io.max` / `DiskRate` 双重封顶，绝不拖垮宿主机。
- **1 MiB 只读 `seed.img` 免 `debugfs -w` 注入**：宿主机直接生成极小只读配置盘注入 SSH 密钥与 `sandbox-id`，取代多次外部 `debugfs -w` 调用；配合预装校验版 `sbx-guest-helper` 的[开发者工具链基镜像](../images/README.md)，显著缩短首次启动准备耗时。
- **可选 XFS `reflink=1` 加速**：在支持 `FICLONE` 且块设备主设备号非零（`Major(st.Dev) != 0`）的 XFS 宿主机上支持零拷贝工作盘克隆，并采用 CoW 感知双轨容量记账，严守 `MinFreeDiskGiB`。

### macOS Apple Silicon（Mac VZ）

- 首次拉起某个已批准环境时构建无租户态、预装匹配版本 `sbx-guest-helper` 的停机黄金盘模板；
- 新建沙箱时在停机一致性校验通过后调用 Darwin 原生 APFS `clonefile(2)` 毫秒级克隆系统盘与预格式化工作盘模板，避免重复 provisioning 与格式化开销。

## 2. 单向一次性预热池（One-Way Single-Use Warm Pool）

即便 CoW 消除了磁盘拷贝，内核、systemd 与 sshd 初始化仍需数秒。预热池在节点本地提前启动空白 VM，将启动等待从用户关键路径中前置消化：

```mermaid
stateDiagram-v2
    [*] --> Replenishing
    Replenishing --> IdleInPool: Boot blank VM + health check
    IdleInPool --> ClaimedBound: Match (env, vcpu, mem, disk) + Claim
    ClaimedBound --> Destroyed: stop / delete / claim failure
    Destroyed --> [*]
```

### 安全与治理红线

1. **池中绝对零租户态与完全离线**：空闲 VM 使用节点内临时一次性管理密钥启动，不含任何租户 SSH 公钥、`sandbox-id`、Workload SPIFFE 证书、`/data/*` 挂载或出口 Grant，且网络层默认完全阻断（Linux `nftables` default-drop / macOS Seatbelt `(deny network*)`）。
2. **认领即刻换身份与刷新熵**：命中规格桶 `(environment, vcpu, memory_mib, disk_gib)` 认领时，原子生成新 SSH 主机密钥、写入新 `sandbox-id`、替换为租户公钥并销毁池临时密钥，然后按需加载工作区或快照流、下发网络策略与 Workload 证书。
3. **严格单向、永不回收（No-Recycle Iron Rule）**：任何已交付给租户的 VM，或在认领过程中失败/超时的 VM，在停止或删除时**一律彻底销毁，严禁洗白回池**，从根本上杜绝跨租户残留污染。
4. **空闲池零租户计量与配额**：闲置预热 VM 归属节点运营预算，不占用任何租户 `quota_reservations`，也不开启 `metering_windows`；仅在认领并确认就绪后才开始租户计量。

节点配置示例（`sbx agent --warm-pool-config /etc/hybridbox/warm-pool.json`）：

```json
[
  {
    "environment": "dev-toolchain-ubuntu2404",
    "vcpu": 2,
    "memory_mib": 2048,
    "disk_gib": 8,
    "target": 2
  }
]
```

运维侧在集成 M2-A 预热池模块后，计划通过以下接口观测池水位（仅 `owner` / `operator` 可见；未链接 M2-A 模块时 CLI 返回本地 `command unavailable in this build`，控制面对应路由在角色不足时先返回 `403`，未接线实现时返回 `501 warm_pool_unavailable`）：

```sh
# 规划中的 M2-A 运维命令（待合并 M2-A 联调生效）
sbx node warm-pool status --node "$NODE_ID"
```

## 3. Type A 跨平台加密工作盘快照（`filetree-cdc-v1`）

### 为什么采用 Canonical File-Tree + FastCDC CAS？

相较裸 ext4 块镜像切块，规范化文件树 + 内容定义分块（FastCDC）具备五项决定性优势：

1. **原生跨平台与跨架构**：屏蔽 Linux 裸 `/dev/vdb` 与 Mac VZ GPT `/dev/vdb1` 分区差异，支持 `linux-firecracker (amd64)` 与 `mac-vz (arm64)` 双向无损恢复；
2. **跨磁盘容量恢复**：目标沙箱工作盘只要不小于快照逻辑体积即可恢复，无需离线 `resize2fs`；
3. **直灌预热池 VM**：认领空白预热 VM 后可直接经高速本地流式通道解包至 `/workspace`，无需冷重启；
4. **高增量去重率**：FastCDC 按内容边界切块，小范围修改工作区仅上传新增变化块，避免 ext4 日志与块位移带来的无效脏块；
5. **天然洁净卫生**：逐条目校验 POSIX 路径树，只保留常规文件、目录与安全相对软链，天然不包含已删除扇区残留，强制拒绝设备文件、FIFO、Socket、`setuid`/`setgid` 权限位与路径穿越。

### 端到端信封加密与防篡改校验

- **严格根目录限定**：`SnapshotManifest.RootPath` 必须为 `/workspace`。`/run/sbx-secrets`（root 属主、`0711` 权限，对齐 `internal/guest/workload_linux.go`）与 `/run/sbx-mounts` 物理强制为 RAM-only `tmpfs`（`TMPFS_MAGIC`），绝不落盘、绝不进入快照；`/etc/hybridbox`、SSH 密钥与 `/data/*` 外部挂载均被排除。
- **随机 DEK + KEK 封装 + 项目作用域隔离**：每份快照使用独立随机 32 字节 DEK 进行 `zstd` 压缩与 `AES-256-GCM` AEAD 加密（AAD 强绑定快照与块摘要），DEK 由控制面/KMS KEK 封装为 `wrapped_dek`；对象存储键绑定项目作用域，彻底消除跨租户收敛加密去重侧信道。同项目增量快照通过继承父快照加密块引用实现高去重。
- **控制面签名与短期预签名票据**：控制面使用 Ed25519 签发 Manifest 摘要签名，并在下发 `snapshot-create` 或 `create --from-snapshot` 指令时动态生成 TTL 不超过 15 分钟的 `SnapshotTransferTicket`（仅存节点内存，绝不进入 Guest VM 或日志）。
- **Fail-Closed 恢复校验**：恢复前校验控制面签名、逐块验证密文摘要与 AEAD Tag、验证明文块 SHA-256 与规范化 `CanonicalTreeSHA256`；任意单比特篡改、块替换或越界路径均立即中止恢复。解包采用 `os.OpenRoot` / `openat2(RESOLVE_BENEATH)` 语义，统一归属 `sbx (1000:1000)` 并剥离特殊权限位。

### Schema `v2 -> v3` 数据模型

Schema v3（`internal/control/schema_v3.go`）在 SQLite / PostgreSQL / MySQL 三方言上无损新增 4 张表，并支持可移植导出/导入：

| 表名 | 用途 |
| --- | --- |
| `snapshots` | 快照权威目录、项目/拥有者隔离、状态机（`creating`/`ready`/`deleting`/`failed`）、`manifest_sha256`、`wrapped_dek` 与 Ed25519 `signature` |
| `snapshot_chunks` | 加密块引用计数（`ref_count`）与脱引时间戳（`unreferenced_at`），支持宽限期后异步 GC |
| `snapshot_chunk_refs` | 快照与块的多对多引用关系，防止重复扣减 |
| `snapshot_quota_limits` | 按作用域配置的 `max_snapshots` 与 `max_snapshot_mib` 快照配额 |

### 控制面 API 与 CLI

控制面路由（全量项目隔离 + OIDC 鉴权 + 幂等键支持）：

- `POST /v1/sandboxes/{id}/snapshots`：触发异步创建 Type A 快照（`viewer` 返回 `403`）；
- `GET /v1/snapshots` / `GET /v1/snapshots/{id}`：列出或查询当前项目内快照；
- `DELETE /v1/snapshots/{id}`：软删快照并递减块引用计数（若正被在途恢复引用则返回 `409`）；
- `POST /v1/sandboxes`：通过可选字段 `from_snapshot_id` 从已就绪快照创建并恢复工作区；
- `GET /v1/nodes/{id}/warm-pool`：观测节点预热池水位（`owner`/`operator`）。

控制面启动参数（`sbx control serve`）：

- `--snapshot-store-url`、`--snapshot-store-bucket`、`--snapshot-store-prefix`、`--snapshot-store-region`（S3 兼容对象存储）
- `--snapshot-store-local-dir`（零外部依赖本地私有对象存储目录）
- `--snapshot-kek-path`（私有 KEK 封装密钥文件）
- `--default-max-snapshots`、`--default-max-snapshot-mib`

CLI 接口说明（`create --from-snapshot` 已在冻结契约落地；`snapshot` 子命令为 M2-B 规划接口，未链接 M2-B 模块时返回本地 `command unavailable in this build`；始终保持 `hbx` 四平台零 `internal/guest` / `internal/snapshot` / `internal/warmpool` 纯客户端边界）：

```sh
# 1. 规划中的 M2-B 快照创建与查询（待合并 M2-B 并配置服务端存储与 KEK 后生效）
hbx snapshot create "$SANDBOX_ID" --name before-refactor --wait
hbx snapshot list
hbx snapshot get "$SNAPSHOT_ID"

# 2. 已落地于冻结契约的恢复创建参数（未接线快照管理器时控制面返回 400 snapshots_unavailable）
hbx create my-dev-fork --node "$NODE_ID" --runtime linux-firecracker \
  --environment /path/to/env.json --from-snapshot "$SNAPSHOT_ID" --wait

# 3. 恢复与核验完成后的清理步骤（规划中的 M2-B 删除命令）
hbx snapshot delete "$SNAPSHOT_ID"
```

## 4. 安全边界透明声明

- **宿主运行期内存边界**：与既有虚拟化模型一致，静态与传输加密仅保护对象存储与传输链路，**不能阻止恶意或已被攻破的普通计算宿主机在运行期读取来宾内存或已解密工作盘明文**。高敏 `S1/S2` 任务必须调度至自有或企业受控节点池。
- **验证与基准脚本**：详见 [Hybridbox 验证指南](hybridbox-verification.md) 中的 `scripts/benchmarks/m2_benchmark.py` 与 `scripts/acceptance/m2_cross_platform_snapshot.py`。

## 相关文档

- [开发者工具链基镜像配方](../images/README.md)
- [Firecracker 宿主限额与隔离边界](../internal/runtime/firecracker/README.md)
- [Hybridbox 验证指南](hybridbox-verification.md)
- [Hybridbox 架构总览](hybridbox-architecture.md)
