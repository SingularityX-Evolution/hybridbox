# Hybridbox 架构

每个控制面管理一个项目。用户提交期望状态，节点主动领取操作并报告观测结果。控制面保存身份、授权和操作记录，节点维护运行时、来宾连接与工作盘。

```mermaid
flowchart TB
  User["CLI / Web"] -->|OIDC| Identity["身份提供方"]
  User -->|HTTPS| Control["控制面"]
  Control --> DB[("SQLite / PostgreSQL / MySQL")]
  Node["节点 Agent"] -->|设备 mTLS| Control
  User <-->|短期授权连接| Node
  Node --> Mac["Lima / VZ"]
  Node --> Linux["Host helper / Firecracker"]
  Mac --> VM["Linux guest"]
  Linux --> VM
  VM --> Work[("工作盘")]
  VM --> Data[("可选数据挂载")]
```

## 一次创建请求

1. [CLI](../cmd/sbx/README.md) 提交节点、镜像、资源规格与幂等键。控制面核对身份、角色、镜像和容量。
2. [生命周期处理](../internal/control/lifecycle.go) 记录请求摘要、实例与异步操作。同一键携带不同参数会被拒绝。
3. [节点](../internal/agent) 保存意图，按批准的配方创建来宾。就绪要求运行时、来宾身份、工作盘和必需挂载都正常。
4. 控制面根据操作 ID、修订号与 generation 合并观测结果。客户端查询操作终态，避免在回包丢失后重复创建。

## 连接和数据

节点使用独立设备证书。短期连接授权限定用户、实例、代际和用途。节点复核访问权限，撤权后关闭相关连接。详见[共享规则](sandbox-sharing.md)与[授权缓存](control-authorization-cache.md)。

工作盘与计算资源分开管理。删除计算后仍须按归属管理留存数据。共享数据卷需要独立验证存储服务、挂载和网络。Mac 上可选的[只读宿主数据集](host-readonly-storage.md)需要节点管理员批准。

## 部署边界

控制进程使用单写模式。备份应覆盖控制库、签名密钥、节点运行时状态和磁盘，恢复时重新核对备份后的授权变化。参见[服务模板](../deploy/README.md)、[镜像指南](../images/README.md)与[扩展接口](architecture/core-enterprise-boundary.md)。
