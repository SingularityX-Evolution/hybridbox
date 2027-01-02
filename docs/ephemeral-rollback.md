# mac-vz 临时工作盘、租约和版本回退

临时盘适合可以重新生成的数据。要保留的结果应在租约有效时另行导出。释放或到期会撤销访问权限，并销毁虚拟机和工作盘。节点进程退出后不能重新挂载临时盘。节点恢复时可以凭原来的归属记录和磁盘锁完成回收。

## 启用条件

- Apple Silicon、macOS 14 或更高版本、Lima 2.2.1、可用的 Seatbelt 以及 Hybridbox 的原生 VZ NBD 扩展。节点报告 `ephemeral_work_disk_supported=true` 后才接收请求。
- 默认由 `--lima` 指定的程序处理全部操作。如管理程序缺少扩展，可通过 `hbx agent --lima-vz-nbd /absolute/path/to/limactl` 指定另一个受信任的 Lima 2.2.1，用于启动挂载 NBD 的虚拟机。该程序必须能对 `--hbx-vz-nbd` 返回 `hbx-vz-nbd-v1`。两个程序使用同一个私有 Lima 目录。
- 控制面无需配置对象存储。启用了持久 BDS 时，临时盘也只使用节点本地存储。每个盘由冷启动的独立虚拟机使用，不能与 `volume_id`、`--volume`、`--bds`、快照恢复、共享挂载或已有的工作盘合用。冲突请求在预留资源前返回 HTTP 400 `invalid_work_disk_policy`。

## 客户端

```sh
hbx --json create build-1 --runtime mac-vz --node "$NODE" --env-id "$ENV_ID" \
  --cpu 1 --memory 1024 --disk 2 --egress offline \
  --work-disk-policy ephemeral --lease-ttl-seconds 600
hbx --json lease get "$SANDBOX"
hbx --json lease renew "$SANDBOX" --lease-id "$LEASE" --expected-lease-epoch 1 --ttl-seconds 120
hbx --json lease release "$SANDBOX" --lease-id "$LEASE" --expected-lease-epoch 2
```

上例按首次创建、一次续租、一次释放的顺序执行。实际调用要使用最近一次响应中的 `lease_id` 和 `lease_epoch`。创建请求仍使用 `POST /v1/sandboxes`，在原请求中增加 `"work_disk_policy":"ephemeral"` 和正整数 `lease_ttl_seconds`。初始响应保留操作字段，并返回盘 ID、租约 ID、代次、到期时间、租约阶段和盘状态。

| 用途 | HTTP 接口 | Go 客户端方法 |
| --- | --- | --- |
| 创建 | `POST /v1/sandboxes` | `CreateSandbox` |
| 查询 | `GET /v1/sandboxes/{id}/lease` | `SandboxLease` |
| 续租 | `POST /v1/sandboxes/{id}/lease/renew` | `RenewSandboxLease` |
| 主动释放 | `POST /v1/sandboxes/{id}/lease/release` | `ReleaseSandboxLease` |

续租和释放都提交 `lease_id` 与 `expected_lease_epoch`。续租还需提供正整数 `ttl_seconds`，在原期限上延长，最远到当前时间后 24 小时。续租、释放与服务端到期扫描在同一行锁下决定结果。过时代次返回 `stale_lease_epoch`，已失效的租约拒绝续租并返回 `lease_inactive`。重复释放同一笔已关闭或正在回收的租约可读取当前结果。

## 存储和回收

每个工作盘使用 `<runtime-state>/mac/ephemeral-bds/<work_disk_id>/`，目录权限为 `0700`。归属文件 `.hbx-ephemeral-owner.json` 包含沙箱 ID、沙箱代次、盘 ID、租约 ID 和策略。节点保留目录、归属文件、`wal/` 和 `objects/` 的 inode，使用 `os.Root` 限制文件访问。

每次启动生成独立的 128 位 NBD 口令，通过进程环境传给 VZ。Seatbelt 仅为回环 NBD 增加指定端口。客机使用 `/dev/vdb` 上的 ext4 文件系统并挂载到 `/workspace`。不要记录进程环境或 NBD URL。

写入先进入本地 WAL。在线封存会把变更页打包到本盘的 `objects/`，校验读回结果，再推进 WAL 检查点。进程维护当前页映射，读请求会保留自己正在使用的分段。旧分段失去全部引用后可在下一次封存中清理。临时检查点只记录增量，不能导出成持久卷或用于跨进程恢复。该模式不启动恢复分段上传，不连接 S3 或控制面的对象代理。

1. 控制面把租约从 `active` 转到 `tearing_down`，递增代次，设置 `access_revoked=true` 并通知节点。节点终止现有连接，按最新指令执行回收。
2. 节点尝试正常停机，必要时强制停止。确认 Lima 停机及宿主代理断开后删除虚拟机，再核对实例和目录都已消失。已有删除记录也必须复查。
3. 节点核对盘归属，撤销本地写权限，关闭 NBD 监听和会话，等待读写结束并释放锁。停机时不再封存。节点重新独占 WAL 锁并记录删除意图，复核归属后删除私有目录，检查目录和活跃盘映射均已消失。
4. 控制面按沙箱 ID、沙箱代次、盘 ID、租约 ID、租约代次核对回执，再核对项目配额记录。主动释放结束于 `released`，到期回收结束于 `expired`。成功时 `work_disk_state=deleted`，租约接口返回 `alert_code: null`。

完成回收需要五项同时成立。计算实例和工作盘均不存在，项目配额已释放，节点槽位与磁盘字节贡献都明确为 0。缺失的计数不能当作 0。遇到无法核实的停机、盘归属冲突、写入未结束或删除失败时，保留现场并返回 `quarantined`、`quarantine_retained` 和具体的 `alert_code`。不要删除记录或手工改写回执来消除阻断。

## 回退检查

控制面沿用 schema 3，冻结代次保存在现有 `settings` 的 `ephemeral_rollback_v1` 项。旧版程序无法执行这项约束。切换版本前，应先用支持租约的控制面和节点完成以下检查。

1. 根项目所有者向 `/v1/admin/ephemeral-rollback/freeze` 发送 `POST {}`。记录 `frozen` 和 `epoch`。冻结仅禁止新建临时盘，已有租约仍可续租和释放。
2. 停止客户端续租，等所有租约完成回收和节点重新上报。待处理命令、隔离盘、冲突回执、过期或缺失的节点报告都要先排查。
3. 向同一前缀下的 `/preflight` 发送 `POST {}`，保存 `snapshot`。在每台 Mac 上分别运行节点预检。节点检查私有运行目录、计算实例、临时盘、活跃写入和旧盘归属，不能代替控制面的配额检查。
4. 对节点和控制面各自的摘要执行 `verify`。在线控制面使用 `POST /v1/admin/ephemeral-rollback/verify`，内容为 `{"snapshot":"<control digest>"}`。设备侧的 `/v1/nodes/self/ephemeral-rollback/preflight` 和 `/verify` 使用 mTLS 并提交本地 `runtime_snapshot`，校验时再提交设备范围的 `snapshot`。
5. 所有校验都必须返回 `verified=true`、`blocking_count=0`，并核对冻结代次与摘要。HTTP 409 或命令非零退出时检查 `rollback_blocked` 及 `blockers`。心跳、操作或文件变化都可能使摘要失效，需要重新预检。切换期间保持冻结并停止写入。若取消回退并恢复了支持租约的全部节点，可向 `/resume` 发送 `POST {}`。

节点命令使用与运行中代理相同的绝对路径。控制面离线命令要求先停止控制服务，使用它的独占写锁。SQLite 省略 `--database-config`。

```sh
hbx control rollback freeze --state "$STATE" --database-config "$DB_CONFIG"
hbx control rollback preflight --state "$STATE" --database-config "$DB_CONFIG"
hbx node rollback preflight --runtime-state "$RUNTIME" --lima "$LIMACTL"
hbx node rollback verify --runtime-state "$RUNTIME" --lima "$LIMACTL" --snapshot "$LOCAL"
hbx control rollback verify --state "$STATE" --database-config "$DB_CONFIG" --snapshot "$CONTROL"
```
