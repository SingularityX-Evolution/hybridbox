# Hybridbox 验证指南

## 无需虚拟机

在仓库根目录运行 `./scripts/verify.sh`。它检查格式和配置，执行模块校验、Go 单元与竞态测试、回环集成、Python 和浏览器逻辑单测及交叉编译。

- `./scripts/build.sh` 在四个目标上检查 `hbx` 的依赖边界，输出平台二进制和带摘要的清单。
- `./scripts/acceptance/mac-vz/verify-provider.sh` 通过本地 HTTP 服务模拟丢包、幂等恢复和乱序轮询。
- 在 `sites/docs` 运行 `npm run check:content` 校验文档链接和侧栏条目。
- [登录与控制台入口](../sites/landing/README.md)和[产品站](../sites/hybridbox/README.md)提供独立的浏览器检查。

## 需要目标环境

| 目标 | 验证内容 |
| --- | --- |
| [Apple 芯片 Mac](../scripts/acceptance/mac-vz/README.md) | 来宾启动、交互终端、撤权和工作盘持久化 |
| [Linux KVM](../images/README.md) | 独立网络、受限 helper、来宾重启和删除计算 |
| [资源调整](releases/sandbox-resource-sizing.md) | 对照运行时和来宾实际规格，核对文件与实例标识 |
| [存储](web-console-walkthrough.md) | 检查真实 FUSE 类型、读写权限和重启后数据 |
| 多节点网络 | 分别记录每台宿主、网络路径、端口授权与连接撤销结果 |

为每次运行保存版本、平台、命令、结果和资源清单。日志需移除登录链接、证书、凭据和个人信息。清理前先核对资源归属，操作结果不明时保留状态以便恢复。
