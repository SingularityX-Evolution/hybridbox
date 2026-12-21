# 运行时与来宾边界检查

对 [Firecracker](../internal/runtime/firecracker)、[Mac VZ](../internal/runtime/macvz) 和 [guest](../internal/guest) 的改动应逐项复核下列行为。

| 边界 | 复核内容 |
| --- | --- |
| Mac 宿主侧网络隔离 | `macvz.go` 的 Seatbelt 策略默认拒绝网络，仅允许 Unix socket 与单个回环管理端口。`macvz.go` 在实际 `limactl start` 外施加该策略，而非仅探测语法。VM 不共享宿主目录，不转发宿主 SSH agent，不继承代理环境。 |
| Firecracker 宿主 helper | 固定 root 配置路径，拒绝 argv，仅接受有界、严格字段的 JSON stdin。`helper.go` 检查配置、镜像和可执行路径的每级目录：root 所有、不可被 group/world 写、无符号链接。镜像还须位于管理员 image_dir 内并匹配摘要。远端 HelperPath 仅作元数据，特权 helper 不读取它。 |
| VMM 进程身份与恢复 | `helper.go` 同时核对 PID、`/proc/PID/root` 与精确 `--id` 参数。API 可用但进程身份不明时拒绝接管；存活进程 API 不可用时拒绝重复启动。强制停止与正常关机分开，只有确认进程退出才报告 stopped。 |
| Linux guest 外网络限制 | 每个 VM 使用独立 netns/TAP；nft input/output/forward 默认 drop，仅开放宿主发起的管理 SSH 及回复。规则位于 guest 外，guest root 无权改写。网络登记标记与 namespace 创建结果决定回滚范围，拒绝接管已有陌生 namespace。 |
| 删除计算与工作盘 | 两种后端都要求观察到停机；删除计算不删除外部工作盘。工作盘所有者、项目及单写占用参与创建检查。Mac 检查磁盘大小、已有文件系统和标签；Firecracker 的工作盘通过独立路径与 hard link 接入 jail，已有盘不重格式化。 |
| Helper 更新与 Ready | 节点先读取并验证将上传的同一份有限大小 ELF 字节，记录 SHA，再用固定命令和 pinned SSH 原子替换 guest helper。运行时正常 Inspect 要求 guest 身份、workspace 与目标 helper 摘要均匹配。失败或中断不能以旧 helper 返回 Ready。 |
| JuiceFS 安装 | 固定 v1.3.1 官方 archive 摘要；宿主与 guest 均验证，限定架构、大小和唯一 regular `juicefs` 成员；不按 archive 路径解包。guest 只原子安装到固定路径并回报摘要。 |
| 秘密与 FUSE 就绪 | 元数据 URL 禁止密码、query 和 fragment；秘密经 SSH stdin 传输，临时文件位于 `/run`，模式 0600；持久化挂载记录先移除 Secrets。systemd argv 不携带秘密值，FUSE 与代理日志输出关闭，错误使用固定信息。就绪检查实际 `fuse.juicefs`、目标路径、只读模式与文件系统响应。 |
| 存储网络与 SSH | SSH 强制 host key pin，关闭未知身份的连接；仅对登记 guest 服务和管理员批准端点建立转发。guest endpoint mapping 只能使用保留回环地址与回环 reverse port。私有 hosts 文件保留 TLS hostname；Linux namespace 发布检查源 FUSE 后将 mount clone 到目标 namespace。 |

在目标平台单独验证来宾无法绕过网络策略、工作盘在重启后可读、未授权的挂载无法访问、更新失败的实例保持未就绪。启用 [只读宿主数据集](host-readonly-storage.md) 时，还要验证撤权后的 VM 停机行为。
