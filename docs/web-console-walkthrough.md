# 在 Web 控制台体验 Mac VM 与 JuiceFS

使用[控制台](web-console.md)进入你有权管理的测试实例。下面假设已经为该实例批准可写的 JuiceFS 挂载 `/data/demo`。运行写入示例前确认目录和权限。

## 1. 交互终端

点击「连接终端」，在左侧输入：

```sh
uname -sm
pwd
printf 'Hello from my Web terminal\n'
```

可以执行 `top`，按 `q` 退出；运行 `sleep 30` 后按 Ctrl-C 体验真实交互。终端有输入或输出时通过后台续签保持同一 shell，连续闲置 5 分钟才关闭；断连不自动重跑命令。

## 2. 写入 JuiceFS

```sh
test "$(findmnt -n -o FSTYPE -T /data/demo)" = fuse.juicefs && \
  printf 'Hello JuiceFS — %s\n' "$(date -Iseconds)" >> /data/demo/my-first-note.txt
sync
cat /data/demo/my-first-note.txt
```

追加写入保留原有内容。`/workspace` 是独立工作盘，`/data/demo` 是 JuiceFS FUSE 挂载点。

## 3. 在文件页查看

右侧选择「文件」→ `/data` → `demo` → `my-first-note.txt`。若已经打开目录，点击「刷新」。文本预览应与终端内容一致。文件页当前提供目录浏览和只读预览，编辑通过终端完成。

## 4. 查看挂载状态

右侧选择「存储」→「检查挂载」。应看到：

| 路径 | 文件系统 | 状态 |
| --- | --- | --- |
| `/workspace` | `ext4` | 已挂载、可读写 |
| `/data/demo` | `fuse.juicefs` | 已挂载、可读写 |

容量来自文件系统报告；JuiceFS 的逻辑容量不等于宿主可用磁盘。

## 5. 自己验证停止、启动后的持久化

完成写入后，点击实例右上角「停止」，等待状态确认为已停止；再点击「启动」，等待运行中且就绪。重新连接终端：

```sh
cat /data/demo/my-first-note.txt
findmnt -T /data/demo -o TARGET,FSTYPE
```

原来的文本应仍存在，文件系统仍为 `fuse.juicefs`。正常停止会断开当前终端；此流程使用停止/启动，不需要删除实例。
