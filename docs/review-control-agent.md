# 控制面与 Agent 回归检查

下表列出应持续覆盖的故障场景。具体测试以 [控制面](../internal/control) 和 [Agent](../internal/agent) 中的源码为准。

| ID / 级别 | 原问题与影响 | 当前修复与验证 | 状态 |
| --- | --- | --- | --- |
| R1 / HIGH | 同一份 report 先应用成功结果，再应用同 revision/generation 的旧 observation，可能把新 BootID/Ready 覆盖回旧状态。 | `internal/control/nodes.go` 的 `appliedResults` 只跳过本批真正应用结果的实例 observation；重复终态结果不压制后续真实健康变化。`internal/agent/reconcile.go` 的 `finish` 在同一把锁下发布结果、本地状态和 observation。`TestAppliedResultTakesPrecedenceOverRacingObservation` 覆盖新结果与旧观察同批、重复结果与新 stopped 观察同批两条路径。 | 已关闭 |
| R2 / HIGH | 生命周期中间进度若直接沿用底层 VM 的 Ready，可能在 required 数据源未完成挂载前向控制面发布 Ready。 | `internal/agent/reconcile.go` 在 running 进度上强制 `Ready=false`；最终成功必须经过 guest 与 required mount 检查。`TestRequiredMountFailureNeverReady` 与 `TestFalseReadyAndStaleOperationRejected` 覆盖 required mount 失败和拒绝虚假成功。 | 已关闭 |
| R3 / HIGH | 只撤销成员/设备而不标记由管理员节点托管的成员 Sandbox，可能保留缓存的可用状态、连接授权或数据访问。 | `internal/control/resources.go` 在同一事务中标记 `AccessRevoked`、取消相关 create/start、撤销 link/grant；`applyRuntime` 禁止迟到报告恢复 Ready。Agent 的 `lookup` 先拒绝撤权实例，reconcile 卸载已登记数据源、关闭转发；卸载失败报告 `StorageCleanupIncomplete`，不伪造 VM 已停止。对应控制面和 Agent 两项 AccessRevocation 回归均通过。 | 已关闭 |
| R4 / MEDIUM | 节点管理员移除镜像配方后，若所有生命周期动作仍要求该配方存在，已拥有的 VM 会无法正常停止或删除计算。 | Agent 对 stop/force-stop/delete 仅允许使用 journal 中原有的本机资源定义；仍绑定 owner/runtime/workdisk/name/resources，忽略远端替换路径。`TestRemovedRecipeAllowsOwnedCleanupWithoutTrustingReplacementPaths` 验证配方移除后正常清理及保留 workdisk identity。 | 已关闭 |
| R5 / HIGH | `internal/agent/reconcile.go` 的 `ready()` 只要求 `State=="running"`，随后通过 guest helper 和 mount 检查重新设置 `Ready=true`。若运行时因 helper SHA 不符、workspace 或身份校验失败返回 running+Ready=false，普通 reconcile 仍可能覆盖其拒绝结果。 | 主 Agent 在 `ready()` 入口保存 `runtimeReady`，在访问 guest 前拒绝 false，并调用 `closeForwards` 清除转发和存储准备状态。独立复核 `TestReconcilePreservesRuntimeReadinessFailure`：HelperDigestMismatch、WorkspaceUnavailable、RuntimeIdentityMismatch 三种原因均保持同一运行中 VM/BootID 且不 Ready；只有运行时自行恢复为 Ready 后才能重新可用。新增及相关竞态回归通过。 | 已关闭 |

## 关键契约

- **幂等与恢复：** 控制面以 actor、scope、idempotency key 和请求摘要绑定同一操作；重复 key 改 payload 返回冲突。Sandbox、Operation、幂等响应及审计在同一数据库事务内保存。生产使用 PostgreSQL 咨询锁，本地开发与测试使用 SQLite 文件锁。单写者锁与请求互斥锁防止并发读改写绕过 revision 检查。Agent 在 VM 变更前落盘 intent；超时记录 Unknown 并重新 Inspect 同一 ID，终态重放复用结果。Unknown 操作未核对前禁止叠加下一生命周期动作。
- **观察状态：** 节点离线不改变 VM observed 状态；generation/revision 过滤旧报告；意外 BootID 变化降低就绪并撤销旧授权。正常 stop 和 force-stop 分开；删除计算前正常停止，并保留工作盘 ID。
- **OIDC 与角色：** 登录使用授权码、S256 PKCE、随机 state/nonce；客户端验证 nonce，控制面验证签名、issuer、audience、有效期和项目成员关系。开发 IdP 只接受回环来源与匹配 Host，并实际签发/校验令牌；`--dev` 不会绕过控制面认证。Alice/Bob 及 owner/operator/viewer 权限、一次性登记、过期登记和独立设备证书均有自动测试。
- **撤权：** 控制面持久化 revoked member/node/grant/link 与 policy revision；Agent 心跳与正在执行的生命周期分开，撤权可取消活动命令。缓存策略超过 30 秒失效，当前连接通过 transport 的复核/撤销入口关闭。此记录确认的是控制/Agent 边界；真实流关闭证据应引用独立连接验收，不能由这些模拟运行时测试替代。
- **存储就绪：** required 挂载失败不能成功；profile read-only 约束合并到健康检查。控制返回的 helper 路径不能替换节点管理员配置。挂载配置与秘密引用可进入 journal，秘密值不写入该操作日志。
- **操作日志：** SQLite 开启 WAL 与 `synchronous=FULL`；审计仅记录时间、actor、action、target。Agent journal 先保存 intent/result 再发布；report 整批事务回滚，外来节点结果不能部分提交。备份和 trust-domain 绑定测试覆盖重开与恢复配置错误。没有将这些测试扩展解释为断电故障或磁盘损坏恢复已验证。
