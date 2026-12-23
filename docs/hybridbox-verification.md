# Hybridbox 验证指南

## 无需虚拟机（离线静态、单测与模拟验证）

在仓库根目录运行 `./scripts/verify.sh`。它检查格式和配置，执行模块校验、Go 单元与竞态测试、回环集成、Python 和浏览器逻辑单测及四平台交叉编译。

- `./scripts/build.sh` 在四个目标（`darwin/arm64`、`linux/amd64`、`linux/arm64`、`windows/amd64`）上检查 `hbx` 的纯客户端依赖边界（禁止链接 `control`/`agent`/`runtime`/`guest`/`snapshot`/`warmpool` 等后端包），在 Linux 和 macOS 上以 `-tags hbx_client_only` 检查依赖，Windows 则检查默认构建。脚本输出 12 个平台二进制和带 SHA-256 摘要的 `bin/manifest.json`。
- `images/build-dev-toolchain.sh --dry-run --print-plan --arch amd64` 在任意宿主上输出开发者工具链基镜像的确定性 JSON 构建计划，无需 root 或 KVM。
- `python3 scripts/benchmarks/m2_benchmark.py --mode simulated --format both` 验证 M2 基准报告生成器与 FastCDC 增量去重/规范化文件树校验逻辑（明确标记为 `simulated`，绝不伪充实机测量数据）。
- `python3 scripts/acceptance/m2_cross_platform_snapshot.py --mode simulated --format both` 验证 Type A 跨平台快照验收清单逻辑、篡改拒收规则、`/run/sbx-secrets` 零泄漏检查及 `cmd/hbx` 客户端文件的直接静态导入扫描（注意：模拟模式不执行四目标 `go list -deps` 传递依赖采集，完整四目标传递依赖重算须在实机/构建主机通过 `--mode hardware` 核验）。
- `./scripts/acceptance/mac-vz/verify-provider.sh` 通过本地 HTTP 服务模拟丢包、幂等恢复和乱序轮询。
- 在 `sites/docs` 运行 `npm run check:content` 校验文档链接和侧栏条目。
- [登录与控制台入口](../sites/landing/README.md)和[产品站](../sites/hybridbox/README.md)提供独立的浏览器检查。

## PostgreSQL 17 空库与生命周期验证

生产控制面使用 PostgreSQL，本地开发和离线测试默认使用 SQLite。CI 的 `postgres-checks` 作业使用 `postgres:17-alpine` 临时服务。手动复现时，只使用独立的本地测试实例，创建空库 `hybridbox_test`，为测试角色授予建库权限。将 `POSTGRES_DSN` 设为 `postgres://USER:PASSWORD@127.0.0.1:PORT/hybridbox_test?sslmode=disable`，再运行以下命令。

```sh
go test -mod=readonly -race -count=1 -v -run '^TestPostgres' ./internal/control ./internal/agent
```

每个控制面测试使用独立的随机命名数据库，结束后删除。用例覆盖空库升级、重启、单写者锁、SQLite 双向迁移、多租户、配额、计量、创建者出口、预热池与快照。Agent 用例通过本地对象存储传输并恢复 6,100 个加密块，使用模拟运行时，不覆盖真实 VM。任何跳过均会使该 CI 作业失败。未设置 DSN 时常规单测无需外部服务。旧迁移合约仍可通过 `SBX_TEST_DATABASE_CONFIG` 和 `SBX_TEST_DATABASE_EMPTY=1` 单独启用，仅允许指定专用空测试库。该模式保留表结构并清理测试数据。

## 需要目标硬件环境（实机验收与基准）

| 目标 | 验证内容 | 入口 / 指南 |
| --- | --- | --- |
| Apple Silicon Mac | 来宾启动、交互终端、撤权、工作盘持久化与 APFS CoW / Warm Pool 耗时 | [Mac VZ 验收指南](../scripts/acceptance/mac-vz/README.md) · `cmd/sbx-runtime-smoke` |
| Linux KVM | 独立网络命名空间、受限 `sbx-host-helper`、RO RootFS + Overlay Delta、来宾重启与删除计算 | [镜像与 Linux 宿主指南](../images/README.md) · `images/verify-linux.py` |
| M2 端到端基准（实机） | 冷全拷贝 vs CoW vs Warm Pool 认领耗时（目标 CoW 降幅 `>= 50%`、Warm Pool p95 `< 1.5s`）、5% 修改增量快照新上传体积 `< 15%`、双向跨架构恢复 | `python3 scripts/benchmarks/m2_benchmark.py --mode hardware --input-json "$EVIDENCE" --format both`（单次 `sbx-runtime-smoke` 耗时可由 `extract_runtime_smoke_sample` 提取合并） |
| M2 跨平台加密快照验收（实机） | `mac-vz (arm64)` <-> `linux-firecracker (amd64)` 双向互迁、脱敏采集记录核对、`hbx snapshot` 真实 CLI 回执、阶段绑定篡改 Fail-Closed、`/run/sbx-secrets`（`0711` `tmpfs`）零泄漏与四平台客户端传递依赖重算及发行版二进制摘要校验 | `python3 scripts/acceptance/m2_cross_platform_snapshot.py --mode hardware --evidence "$EVIDENCE" --manifest bin/manifest.json --expected-commit "$EXPECTED_COMMIT"` |
| 资源调整 | 对照运行时和来宾实际规格，核对文件与实例标识 | [资源调整发布说明](releases/sandbox-resource-sizing.md) |
| 存储与控制台 | 检查真实 FUSE 类型、读写权限和重启后数据 | [Web 控制台演练](web-console-walkthrough.md) |
| 多节点与创建者出口 | 记录宿主、STUN P2P / DERP 中继计量、`hbx daemon` `<1s` 断流与连接撤销结果 | [创建者出口](m1-creator-egress.md) · [多租户与计量](m1-multi-tenant-metering.md) |

为每次实机运行保存版本、平台、命令、结果和资源清单；严禁将 `simulated` 模式结果作为实机硬件证据。日志需移除登录链接、证书、凭据和个人信息。清理前先核对资源归属，操作结果不明时保留状态以便恢复。
