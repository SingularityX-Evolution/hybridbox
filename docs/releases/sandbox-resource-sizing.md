# Sandbox 资源配置与升级

## 行为与兼容

- Web 创建默认 2 vCPU、2048 MiB 和 1 GiB 工作盘。旧网页请求省略 CPU 和内存时使用同样的默认值。CLI 的创建默认工作盘仍为 4 GiB。
- 内存最少 512 MiB，使用 256 MiB 步长。Firecracker 支持 1 vCPU 或 2 至 32 的偶数核。节点发布的安装上限、物理预算和当前分配/预留决定可用规格。工作盘承诺和磁盘底线仍由运行时检查。
- 控制面校验项目、节点资格、宿主与单台预算。Mac 和 Linux Host Helper 在运行时锁内复核，连同待确认或待分配的计算资源算入预算。停止的 VM 保留配置和磁盘，启动时重新争用可用计算预算。每个节点的预算属于该安装，合用物理宿主的各安装需由部署方划分预算。
- 实例所有者和项目管理员可在期望状态和节点观测均为停止时改配。已有「管理」共享仍授予启停权限。请求保存修订号、幂等键和目标规格。节点单次原子更新既有运行时记录，控制面在收到匹配目标规格的停止结果后才提交目录规格。磁盘、镜像、挂载、实例 ID、所有者和共享记录继续使用既有值。
- 控制面下发前再核对权限。已下发请求遇到撤权时，只下发核对指令，尚未应用的改配会结束失败，已经写入的规格据实收敛。丢失结果会保留阻塞并用原操作 ID 核对；管理员应保留节点记录并等待已登记节点恢复。旧节点保留默认规格入口，定制或改配需要明确的版本能力。

## 构建和升级

1. 运行 `./scripts/verify.sh` 和 `./scripts/build.sh`。保存构建清单、镜像和内核摘要。
2. 暂停新请求，等待操作达到终态。备份控制库、密钥、节点日志、运行时记录与干净停机后的磁盘。记录共享和撤权状态。
3. 先在隔离环境核对控制面、Agent 和 Linux Host Helper。运行 `hbx --json nodes`，检查 `resource_sizing`、`resource_limits` 和 `status.capacity`。旧节点可能只支持默认规格。
4. 回退前核对未决操作和已应用规格。必要时先调回旧运行时支持的规格，再切换二进制。恢复时使用同一恢复点的数据库、节点记录和磁盘，并重新核对后续撤权。

## 隔离验收

在 Apple 芯片 Mac 上构建并准备镜像后，将单个环境描述文件路径放入 `SBX_ENVIRONMENT`。为本次实验分配独立目录。

```sh
scratch=$(mktemp -d)
NO_PROXY=127.0.0.1,localhost,::1 no_proxy=127.0.0.1,localhost,::1 \
  python3 scripts/smoke-sizing.py --state "$scratch/state" \
  --environment "$SBX_ENVIRONMENT" --evidence "$scratch/results.json"
```

该脚本用真实 VZ 虚拟机从经认证的 Web 桥创建、停止、改配并重启。维护来宾侧两份测试哈希、实例/启动标识与有效 RAM，模拟一次原子写失败后重新启动。成功后清理本次实例和私有状态；发生无法核对的故障时保留实验室以便恢复。

在两个不同架构的独立 KVM 测试节点上，按[镜像和 Linux 主机说明](../../images/README.md)用批准的内核、根盘和候选 Helper。每个节点使用测试专用控制面、库、允许列表、Helper 根目录、节点身份及测试用户。确认 `/dev/kvm`、Firecracker/jailer 1.17.0，并验证候选 Host Helper 的 `probe`、节点在线连接及能力字段。先用一台普通节点，再用已配对的项目共享节点，各自使用本次的空状态和测试实例。

```sh
hbx create sizing-test --runtime linux-firecracker --node TEST-NODE \
  --environment /absolute/test-environment.json --cpu 1 --memory 1536 --disk 1 --wait
hbx exec sizing-test -- sh -ceu 'printf root > "$HOME/sizing-root"; printf work > /workspace/sizing-work; sync'
hbx exec sizing-test -- sh -ceu 'nproc --all; grep MemTotal /proc/meminfo; cat /etc/hybridbox/sandbox-id /proc/sys/kernel/random/boot_id; findmnt -T "$HOME/sizing-root"; findmnt -T /workspace/sizing-work; sha256sum "$HOME/sizing-root" /workspace/sizing-work'
hbx stop sizing-test --wait
hbx resize sizing-test --cpu 2 --memory 2048 --idempotency-key release-sizing-up --wait
hbx start sizing-test --wait
# Repeat the guest check and compare file hashes, devices and sandbox ID.
hbx stop sizing-test --wait
hbx resize sizing-test --cpu 1 --memory 1280 --idempotency-key release-sizing-down --wait
hbx start sizing-test --wait
# Repeat the guest check. Verify the boot ID changes and vCPU/RAM follow both requests.
```

Verify exact idempotent retries, changed-parameter retry rejection, guest-side reads by an unchanged share recipient and permission denial when that share is revoked. Reject running, over-budget, invalid-topology and old-Helper requests. Test failure recovery on the dedicated node by temporarily enforcing a tighter **test** runtime CPU limit after queuing a stopped resize and before dispatch, then restore the limit and verify the original configuration boots. If simulating response loss, reconnect the same node and let it recover the same operation before submitting another action. Record the node version, lease, operation IDs, system/work hashes and effect on guest CPU and RAM. Stop and delete only the test compute, then retire its isolated state and its test-only retained work disk according to the temporary node inventory.
