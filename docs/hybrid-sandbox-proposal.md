# Choosing a sandbox host

Use Hybridbox when several machines need a common inventory and access policy while each node retains its own VM state.

| Host | Runtime | Prepare before enrollment |
| --- | --- | --- |
| Apple silicon | Lima with VZ | ARM64 guest image, guest helper and space for work disks |
| Linux | Firecracker with KVM | Supported kernel, root filesystem, jailer and restricted host helper |

Select an explicit node and matching environment for each sandbox. Check available CPU, memory, disk and network reachability before placing work. Moving to another architecture requires an appropriate image and a separate data transfer plan. Treat a persistent work disk, a shared dataset and a control-plane backup as distinct recovery resources.

See [architecture](hybridbox-architecture.md), [image preparation](../images/README.md) and [deployment checks](hybridbox-mvp-plan.md).
