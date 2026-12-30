// Chinese for the text in index.html (zh), and every sentence that changes while the page is used (live).

export const zh = {
  title: 'Hybridbox — 自托管的 AI 编程 Agent 微虚机沙箱 · 共享一台电脑，用上整个集群',
  skip: '跳到正文', menu: '菜单', navLabel: '页面', langLabel: '语言', osLabel: '操作系统', startLinks: '项目链接',
  nav1: '交互演示', nav2: '架构', nav3: '快照', nav4: '团队', nav5: '安全', docs: '文档', console: '控制台',
  copy: '复制', simulation: '模拟演示', more: '更多', moreOutput: '显示全部', yes: '可以', no: '不可以', supported: '支持', unsupported: '不支持',

  h1: '共享一台电脑，用上整个集群。',
  lead: '今天，Hybridbox 把你和团队自有的 Linux 与 Apple Silicon Mac 机器组成隔离的 Linux 微虚拟机沙箱池，供编程智能体使用——用一个 <code>hbx</code> 命令行和一个控制面自托管，或直接使用托管 Beta 控制台。开放的社区算力池在路线图中（M3），仅承载 <code>S0</code> 公开或脱敏任务。每个沙箱只看得到你给它的文件，默认禁止直连公网。',
  openConsole: '打开控制台', heroTry: '在线体验沙箱',
  partSecrets: '机密数据', partSeed: '种子盘', partWritable: '可写层', partRoot: '根镜像', partNode: '你的节点',

  useH: '拆解一个沙箱：从创建到销毁', useP: '在池中的 Linux 或 Mac 节点上走完一次完整生命周期：每一步都展示真实命令、输出与对应变化的结构层。', useMore: '其他操作', rNone: '现在还没有沙箱。',
  bCreate: '创建沙箱', bCopyIn: '拷入一个项目', bTest: '运行测试', bFix: '应用智能体的补丁', bSnapshot: '做一份快照', bOutside: '在 /workspace 之外写文件', bStop: '停止', bStart: '重新启动', bResize: '调整规格', bDelete: '删除', bSettings: '节点和规格',
  fNode: '节点', oStudio: 'studio（Linux）', oMac: 'mac-mini（Mac）', fMemory: '内存，MiB', fDisk: '磁盘，GiB',
  useMoreInfo: '图中是用 <code>hbx agent --cow-mode auto</code> 启动的 Linux 节点：沙箱共享根镜像，各有自己的可写层，以及一块存放 SSH 密钥的小种子盘。在 Mac 上，每个沙箱改为拥有自己的系统盘克隆。<code>hbx exec</code> 的输入最大 4 MiB。',

  archH: '五层架构，看懂算力池如何运转', archP: '最上层是你的工具，最下层是可迁移快照。悬停任意组件查看说明，或追踪一次请求，看看它如何从终端到达沙箱。',
  chipLinux: 'Linux 节点', chipMac: 'Mac 节点', chipStore: '快照存储',
  arch_clients: '客户端',
  arch_transport: '传输',
  arch_control: '控制面',
  arch_compute: '计算节点',
  arch_snapshots: '快照',
  archGo_request: '追踪一次请求', archR_request0: '共五步，从你的终端到沙箱。', archWhat: '追踪路径', archRoute1: '一次请求', archRoute2: '出网流量', archRoute3: '一次快照', archApart: '展开层级',

  netH: '用你自己的网络出网，不借用节点公网出口', netP: 'Linux Firecracker 与 Mac VZ 节点均支持创建者出口。在本机运行 <code>hbx daemon</code>，沙箱的 HTTP/HTTPS 流量就能通过隧道走你的网络或本地代理。代理凭据留在本机，隧道断开时流量随即停止。WebSocket 连接收到 ACK 后等 2 秒再发心跳，12 秒内未更新就关闭。<a href="https://hybridbox.singularity-x.ai/zh/docs/security/creator-egress/">了解创建者出口</a>',
  netMoreInfo: '创建或恢复沙箱时必须选择出口。用 <code>--egress creator</code> 连接自己的守护进程，用 <code>--egress clash --clash-file FILE</code> 新建中继配置，用 <code>--egress relay --egress-profile ID</code> 复用已有配置，或用 <code>--egress offline</code> 禁止出网。多个守护进程可用时，用 <code>--egress-node ID</code> 指定一个。访问公网 Web 时，命令行会为隧道设置 <code>proxy_public_web: true</code>，允许访问 TCP 端口 80 和 443。',
  netStop: '停掉 hbx daemon', netR0: '出口隧道已开启：沙箱经由你的本机访问外网。', netBox: '沙箱', netLaptop: '你的本机', netWeb: '互联网',
  netRuler: '兼容版心跳演示：以三分之一的真实速度播放', net200: '200 毫秒：应收到心跳', net650: '650 毫秒：授权作废', net1000: '1,000 毫秒内：全部关闭',

  snapH: '在 Linux 与 Mac 节点间无缝迁移工作区', snapP: '快照是 <code>/workspace</code> 全部文件的加密副本，可在池内另一架构节点的新沙箱中直接恢复。<a href="https://hybridbox.singularity-x.ai/zh/docs/guides/storage/">查看快照文档</a>',
  snapMoreInfo: '快照不包含系统注入的运行时密钥（<code>/run/sbx-secrets</code>）或外部挂载（<code>/data</code>），也不包含系统改动、内存和运行中的程序；你主动保存在 <code>/workspace</code> 中的文件会随工作区一并加密备份。快照存放在本地目录或兼容 S3 的存储里。如需复用外部数据，创建沙箱时可选择已在存储插件市场配置的 FUSE 实例。',
  snapA: 'Linux 节点，amd64', snapB: 'Mac 节点，arm64', snapB0: '做一份快照', snapR0: '存储还是空的。',

  poolH: '提前预热纯净空机，用后即毁', poolP: '节点可提前启动几台零租户、断网状态的纯净虚拟机待命。每台只分配给一个沙箱，随沙箱一起销毁、绝不复用。默认关闭。', poolBlanks: '预热空机', poolYours: '你的沙箱', poolClaim: '创建沙箱', poolR0: '四台预热空机已待命。',

  teamH: '多租户工作空间、单沙箱共享与团队配额', teamP: '通过邀请链接拉团队加入共享工作空间，或按权限精细共享单个沙箱，随时一键收回。<a href="https://hybridbox.singularity-x.ai/zh/docs/api/auth/">角色与共享</a>',
  teamMoreInfo: '工作空间里的每个成员也有角色。<b>owner</b> 管理工作空间内的全部沙箱、邀请链接与成员。<b>operator</b> 可创建并使用自己的沙箱。<b>viewer</b> 仅可查看，且只能被授予“查看”权限。',
  teamTable: '各项权限允许做什么', teamAct: '操作', teamView: '查看', teamUse: '使用', teamManage: '管理', teamOwner: '所有者',
  team1: '看状态和操作记录', team2: '运行命令、读写文件', team3: '打开它的服务', team4: '启动和停止', team5: '共享、调整规格、删除',
  teamPick: 'Bob 可以', teamRuse: 'Bob 可以在里面工作。', teamRevoke: '收回权限',
  quotaH: '个人、项目和组织的配额', quotaP: '三级在同一步里一起核对，涵盖沙箱数量、vCPU、内存和磁盘。', quotaAsk: '要申请的 vCPU', quotaROk: '还有 2 个 vCPU 的余量。', quotaProject: '项目', quotaOrg: '组织',
  meterH: '纯整数权威计量', meterP: 'vCPU 与内存自沙箱就绪起精确计时，快照存储、GPU 与中继流量同样按整数单位记账，不绑定任何计费定价体系。',

  secH: '沙箱之间靠什么隔开', secP: '每个沙箱都是一台有自己 Linux 内核的虚拟机，外面还有几道墙。', secTable: 'Linux 节点和 Mac 节点上的隔离', secWall: '隔离',
  sec1: '机器', sec1l: 'Firecracker v1.17.0，基于 KVM', sec1m: 'Apple 虚拟化，经由 Lima 2.2.1', sec2: '进程', sec2l: 'Jailer，每个线程都有 seccomp', sec2m: '禁止联网的 Seatbelt 配置', sec3: '上限', sec3l: 'cgroup v2：CPU、内存、进程数、磁盘速度', sec3m: '固定的 vCPU、内存和磁盘大小', sec4: '网络', sec4l: '独立命名空间，nftables 默认拦截流量', sec4m: '只能走你允许的代理', sec6: '访问', sec6b: '托管控制台支持 GitHub 登录，自托管接入你的 OIDC 服务；节点使用双向 TLS，每次连接均需最长 5 分钟的签名授权',
  secLimitH: '安全边界：它防不住什么', secLimitP: '谁控制了节点，谁就能读到上面正在运行的沙箱的内存和文件。共享节点以及未来 M3 社区算力池仅承载 <code>S0</code> 公开或脱敏任务；机密代码、敏感数据与凭据（<code>S1</code>/<code>S2</code>）请仅运行在你或组织可控的自有节点上。<a href="https://hybridbox.singularity-x.ai/zh/docs/security/threat-model/">阅读威胁模型</a>',

  platH: '跨平台支持矩阵', platP: '同一个控制面可以同时使用 Linux 节点和 Mac 节点。Web 控制台在浏览器里打开。<a href="https://hybridbox.singularity-x.ai/zh/docs/guides/mac-linux-sandbox-pool/">搭建 Mac + Linux 沙箱池</a>', platTable: '支持的系统', platPart: '组件', platMac: 'macOS，Apple 芯片', plat1: 'hbx 和 hbx daemon', plat3: '节点',

  startH: '用托管控制台快速上手，或安装 hbx 自托管', startP: '可直接打开托管控制台（GitHub 登录），创建工作空间、邀请成员并一键接入你的第一台 Mac 或 Linux 节点；或安装下方 <code>hbx</code> 命令行（脚本自动校验官方 SHA-256），按<a href="https://hybridbox.singularity-x.ai/zh/docs/quickstart/">快速开始</a>在本地启动自托管控制面。',
  start1: '登录', start3: '创建沙箱', start3Note: '请将 <code>studio</code> 换成目标节点的编号，并使用该节点批准的环境清单 <code>env.json</code>（Linux Firecracker 需含 <code>kernel</code> 与 <code>kernel_sha256</code>，结构见<a href="https://hybridbox.singularity-x.ai/zh/docs/api/lifecycle/">生命周期 API</a>）。', start4: '在里面运行', start5: '停止它', linkReleases: '版本发布', linkSecurity: '安全策略', linkLicence: 'MIT 许可证',
};

export const live = {
  en: {
    copy: 'Copy', copied: 'Copied', copyByHand: 'Select and copy', moreOutput: 'Show all', lessOutput: 'Show less', rWorking: 'Working…',

    // what the cards say
    partSecrets: 'Secrets', partWorkspace: '/workspace', partSeed: 'Seed disk', partWritable: 'Writable layer', partRoot: 'Root image', partSystem: 'System disk', partNode: 'Your node', xCopyName: 'Snapshot',
    xSecrets: 'In memory only, at /run/sbx-secrets. Gone when the sandbox stops.', xWorkspace: 'Your files, on a disk of their own. It is all that a snapshot copies.', xSeed: 'A small read-only disk with the SSH key and the sandbox id.', xWritable: 'Changes to the system land here, for this sandbox only.', xRoot: 'The Linux system, shared by sandboxes and read-only.', xSystem: 'A clone of the Linux system, for this sandbox only.', xNode: 'A Linux compute node in the pool. It runs hbx agent.', xNodeMac: 'A Mac compute node in the pool. It runs hbx agent.', xCopy: 'An encrypted copy of /workspace.',
    arch_clients: 'Clients', arch_transport: 'Transport', arch_control: 'Control plane', arch_compute: 'Compute nodes', arch_snapshots: 'Snapshots',
    x_clients: 'What you use. It runs on macOS, Linux and Windows.', x_transport: 'Nodes use mutual TLS. Connections run directly or through a relay, and STUN is optional.', x_control: 'Decides who may do what, and keeps the records.', x_compute: 'Linux and Mac compute nodes in the pool. Each runs hbx agent.', x_snapshots: 'Copies of /workspace, encrypted with AES-256-GCM. A signed manifest lists the pieces of each.',
    n_laptop: 'hbx', x_laptop: 'The command line, for macOS, Linux and Windows.', n_browser: 'Web console', x_browser: 'Hosted or self-hosted Web console: workspaces, invites, nodes and sandboxes in a browser.', n_daemon: 'hbx daemon', x_daemon: 'Routes web traffic from Linux and Mac sandboxes through your machine or local proxy.', n_grant: 'Signed grant', x_grant: 'Opens connections to one sandbox, for up to 5 minutes.', n_relay: 'sbx-relay', x_relay: 'Passes traffic on when there is no direct way.', n_tunnel: 'Egress tunnel', x_tunnel: 'Routes sandbox HTTP/HTTPS traffic through your machine. The tunnel closes if the session expires or access is revoked.',
    n_server: 'hbx control serve', x_server: 'Checks sign-in, role and quota, then gives the node its order.', n_db: 'Database', x_db: 'PostgreSQL in production, SQLite for a local start.', n_ledger: 'Usage ledger', x_ledger: 'Counts what sandboxes use, in whole units.', n_linux: 'Linux node', x_linux: 'Runs sandboxes with Firecracker on KVM.', n_sandbox: 'Sandbox', x_sandbox: 'A virtual machine with its own Linux kernel and disks.', n_pool: 'Warm pool', x_pool: 'Zero-tenant pre-warmed VMs ready ahead of demand.', n_mac: 'Mac node', x_mac: 'Runs sandboxes with Apple Virtualization.', n_chunks: 'Pieces of /workspace', x_chunks: 'With --parent, only the pieces that changed are stored again.', n_store: 'Snapshot store', x_store: 'A folder or S3-compatible storage.',
    netBox: 'Sandbox', xNetBox: 'Its outbound HTTP/HTTPS traffic can only enter the tunnel.', netLaptop: 'Your machine', xNetLaptop: 'hbx daemon forwards traffic through your network and local proxy.', netWeb: 'The internet', xNetWeb: 'Sees your machine or its local proxy—not the node’s exit.', snapA: 'Linux node, amd64', xSnapA: 'The sandbox “research” works here.', snapB: 'Mac node, arm64', xSnapB: 'A new sandbox opens the same files here.', poolBlanks: 'Warm pool VMs', xBlank: 'No user, no files, no internet access.', poolYours: 'Your sandbox', xYours: 'New identity, new keys, and a /workspace for your files.',
    bTest: 'Run its tests', bTestAgain: 'Run the tests again',
    rForm: '{node}, {cpu} vCPU, {memory} MiB, {disk} GiB.',
    rCreated: 'It is running. Direct internet access is blocked by default.', rCopied: 'The project is in /workspace.', rFailed: 'One of four tests fails.', rFixed: 'The agent’s patch changed one file.', rPassed: 'All four tests pass.',
    rOutside: 'This file is in the writable layer. A snapshot will not include it.', rOutsideMac: 'This file is on the system disk. A snapshot will not include it.',
    rSnapshot: 'An encrypted copy of /workspace is stored.', rStopped: 'The disks are kept. The secrets were only in memory, so they are gone.', rStarted: 'It is running again, with the same files.',
    rResized: 'The next start uses {cpu} vCPU and {memory} MiB.', rDeleted: 'The machine is gone. The work disk stays on the node.',
    wCreate: 'There is no sandbox.', wExists: 'It already exists.', wStart: 'Start it first.', wRunning: 'It is already running.', wStopped: 'It is already stopped.', wStopFirst: 'Stop it first.', wSameSize: 'Choose another vCPU or memory value, then resize.',
    wProject: 'Copy a project in first.', wFixed: 'The patch is already applied.', wTest: 'Run the tests first.', wCopied: 'The project is already there.',

    archTouch: 'Your tools sit at the top, portable snapshots at the bottom. Tap any component to inspect it, or trace a request across the stack.',
    archGo_request: 'Trace a request', archGo_network: 'Trace the network', archGo_snapshot: 'Trace a snapshot', archNext: 'Next step', archAgain: 'Start over',
    archR_request0: 'Five steps, from your terminal to the sandbox.', archR_request1: 'hbx sends your request and sign-in to the control plane.', archR_request2: 'It checks your role and quota, and records the request.', archR_request3: 'The node starts a machine, or takes a pre-warmed one from its pool.', archR_request4: 'The control plane signs a grant for this sandbox. It lasts up to 5 minutes.', archR_request5: 'hbx connects with the grant, directly or through a relay.',
    archR_network0: 'Three steps on Linux or Mac nodes.', archR_network1: 'Outbound HTTP/HTTPS traffic can only enter the egress tunnel.', archR_network2: 'The tunnel ends at hbx daemon on your machine.', archR_network3: 'The daemon sends it on, through your network and proxy.',
    archR_snapshot0: 'Three steps, from Linux to a Mac.', archR_snapshot1: 'The files in /workspace are cut into pieces, compressed and encrypted.', archR_snapshot2: 'The pieces and a signed list go to the store.', archR_snapshot3: 'A new sandbox on a Mac opens them.',

    netStop: 'Stop hbx daemon', netStart: 'Start hbx daemon', netR0: 'Open. Outbound traffic leaves through your machine.', netR1: 'The control plane waits for the next heartbeat…', netR2: 'Closed. The sandbox runs on, without falling back to the node proxy.',

    snapB0: 'Take a snapshot', snapB1: 'Open it on the Mac', snapB2: 'Change some files', snapB3: 'Take the next snapshot', snapB4: 'Start over',
    snapR0: 'The store is empty.', snapR1: 'An encrypted copy is in the store.', snapR2: 'A new sandbox on the Mac has the same files.', snapR3: 'The edit touched 3 of the 16 pieces.', snapR4: 'With --parent, only those 3 pieces were stored.',

    poolClaim: 'Create a sandbox', poolDelete: 'Delete it', poolR0: 'Four pre-warmed machines are ready.', poolR1: 'The sandbox took one. The node starts another.', poolR2: 'The pool is back to four.', poolR3: 'Destroyed. It never goes back to the pool.',

    teamRview: 'Bob can look, but not run anything.', teamRuse: 'Bob can work in it.', teamRmanage: 'Bob can also start and stop it.', teamRprivate: 'Bob is out, and his open connections are closed.',
    quotaROk: 'There is room for {ask} more vCPU.', quotaRuser: 'Refused. Alice has only 4 vCPU left.', quotaRproject: 'Refused. The project has only 6 vCPU left.', quotaRorg: 'Refused. The organization has too few vCPU left.',
  },
  zh: {
    copy: '复制', copied: '已复制', copyByHand: '请手动复制', moreOutput: '显示全部', lessOutput: '收起', rWorking: '进行中…',

    partSecrets: '机密数据', partWorkspace: '/workspace', partSeed: '种子盘', partWritable: '可写层', partRoot: '根镜像', partSystem: '系统盘', partNode: '你的节点', xCopyName: '快照',
    xSecrets: '只在内存里，位于 /run/sbx-secrets。沙箱一停就没有了。', xWorkspace: '你的文件，单独一块盘。快照只复制这一部分。', xSeed: '一块只读小盘，存放 SSH 密钥和沙箱编号。', xWritable: '对系统的改动写在这里，只属于这个沙箱。', xRoot: 'Linux 系统，由多个沙箱共享，只读。', xSystem: 'Linux 系统的克隆，只属于这个沙箱。', xNode: '池中的 Linux 计算节点，运行 hbx agent。', xNodeMac: '池中的 Mac 计算节点，运行 hbx agent。', xCopy: '/workspace 的加密副本。',
    arch_clients: '客户端', arch_transport: '传输', arch_control: '控制面', arch_compute: '计算节点', arch_snapshots: '快照',
    x_clients: '你使用的工具，可在 macOS、Linux 和 Windows 上运行。', x_transport: '节点用双向 TLS。连接可以直连，也可以走中继，STUN 可选。', x_control: '决定谁能做什么，并留下记录。', x_compute: '算力池中的 Linux 和 Mac 节点，每台都运行 hbx agent。', x_snapshots: '/workspace 的副本，用 AES-256-GCM 加密。每份的数据块都列在一份签名清单里。',
    n_laptop: 'hbx', x_laptop: '命令行，可在 macOS、Linux 和 Windows 上使用。', n_browser: 'Web 控制台', x_browser: '托管或自托管 Web 控制台：在浏览器里管理工作空间、邀请成员、节点与沙箱。', n_daemon: 'hbx daemon', x_daemon: '让 Linux 和 Mac 节点上的沙箱通过你的本机或本地代理访问 Web。', n_grant: '签名授权', x_grant: '打开通往一个沙箱的连接，最长 5 分钟。', n_relay: 'sbx-relay', x_relay: '无法直连时，由它转送流量。', n_tunnel: '出口隧道', x_tunnel: '将沙箱的 HTTP/HTTPS 出网流量回流至你的本机。连接断开或撤权时，隧道关闭。',
    n_server: 'hbx control serve', x_server: '核对登录、角色和配额，再给节点下达指令。', n_db: '数据库', x_db: '生产环境用 PostgreSQL，本地试用可用 SQLite。', n_ledger: '用量账本', x_ledger: '以整数记录沙箱用了多少资源。', n_linux: 'Linux 节点', x_linux: '用 Firecracker 和 KVM 运行沙箱。', n_sandbox: '沙箱', x_sandbox: '一台虚拟机，有自己的 Linux 内核和磁盘。', n_pool: '预热池', x_pool: '提前启动好的零租户预热空机。', n_mac: 'Mac 节点', x_mac: '用 Apple 虚拟化运行沙箱。', n_chunks: '/workspace 的数据块', x_chunks: '用 --parent 时，只重新存有变化的数据块。', n_store: '快照存储', x_store: '本地目录或兼容 S3 的存储。',
    netBox: '沙箱', xNetBox: '它的 HTTP/HTTPS 出网流量只能进入出口隧道。', netLaptop: '你的本机', xNetLaptop: 'hbx daemon 经由你的网络与本地代理转发流量。', netWeb: '互联网', xNetWeb: '对端看到的是你的本机或本地代理，而非节点出口。', snapA: 'Linux 节点，amd64', xSnapA: '沙箱 research 在这里工作。', snapB: 'Mac 节点，arm64', xSnapB: '新沙箱在这里打开同样的文件。', poolBlanks: '预热空机', xBlank: '没有用户和文件，也不能上网。', poolYours: '你的沙箱', xYours: '新身份、新密钥，还有存放你文件的 /workspace。',
    bTest: '运行测试', bTestAgain: '再跑一次测试',
    rForm: '{node}，{cpu} 个 vCPU，{memory} MiB，{disk} GiB。',
    rCreated: '沙箱运行起来了，默认禁止直连公网。', rCopied: '项目已放进 /workspace。', rFailed: '四个测试里有一个没通过。', rFixed: '智能体的补丁改了一个文件。', rPassed: '四个测试全部通过。',
    rOutside: '这个文件在可写层里，快照不会包含它。', rOutsideMac: '这个文件在系统盘上，快照不会包含它。',
    rSnapshot: '/workspace 的加密副本已存好。', rStopped: '磁盘都保留。机密数据只存在于内存，所以没有了。', rStarted: '又运行起来了，文件都在。',
    rResized: '下次启动使用 {cpu} 个 vCPU 和 {memory} MiB。', rDeleted: '机器已删除，工作盘仍留在节点上。',
    wCreate: '还没有沙箱。', wExists: '沙箱已经存在。', wStart: '请先启动它。', wRunning: '它已经在运行。', wStopped: '它已经停止。', wStopFirst: '请先停止它。', wSameSize: '先换一个 vCPU 或内存数值，再调整规格。',
    wProject: '请先拷入一个项目。', wFixed: '补丁已经应用过了。', wTest: '请先运行测试。', wCopied: '项目已经在里面了。',

    archTouch: '最上层是你的工具，最下层是可迁移快照。轻触任意组件查看说明，或追踪一次请求，看看它如何从终端到达沙箱。',
    archGo_request: '追踪一次请求', archGo_network: '追踪出网流量', archGo_snapshot: '追踪一次快照', archNext: '下一步', archAgain: '从头再来',
    archR_request0: '共五步，从你的终端到沙箱。', archR_request1: 'hbx 把你的请求和登录身份发给控制面。', archR_request2: '控制面核对角色和配额，并记下这个请求。', archR_request3: '节点启动一台机器，或从预热池里领一台预热空机。', archR_request4: '控制面为这个沙箱签发授权，最长 5 分钟有效。', archR_request5: 'hbx 凭授权连上沙箱，直连或经过中继。',
    archR_network0: '共三步，适用于 Linux 或 Mac 节点上的沙箱。', archR_network1: 'HTTP/HTTPS 出网流量只能进入出口隧道。', archR_network2: '隧道的另一头是你本机上的 hbx daemon。', archR_network3: 'hbx daemon 用你的网络和代理把流量发出去。',
    archR_snapshot0: '共三步，从 Linux 到 Mac。', archR_snapshot1: '/workspace 里的文件被切成数据块，压缩并加密。', archR_snapshot2: '数据块和一份签名清单送进存储。', archR_snapshot3: 'Mac 上的一个新沙箱打开它们。',

    netStop: '停掉 hbx daemon', netStart: '启动 hbx daemon', netR0: '出口隧道已开启：沙箱经由你的本机访问外网。', netR1: '控制面在等下一次心跳…', netR2: '已关闭。沙箱照常运行，不会回落到节点代理。',

    snapB0: '做一份快照', snapB1: '在 Mac 上打开', snapB2: '改几个文件', snapB3: '再做一份快照', snapB4: '从头再来',
    snapR0: '存储还是空的。', snapR1: '加密副本已存好。', snapR2: 'Mac 上的新沙箱里是同样的文件。', snapR3: '改动涉及 16 个数据块里的 3 个。', snapR4: '用了 --parent，只存这 3 个数据块。',

    poolClaim: '创建沙箱', poolDelete: '删除它', poolR0: '四台预热空机已待命。', poolR1: '沙箱领走了一台，节点再启动一台补上。', poolR2: '池里又是四台。', poolR3: '已销毁，绝不放回池里。',

    teamRview: 'Bob 只能看，不能运行任何东西。', teamRuse: 'Bob 可以在里面工作。', teamRmanage: 'Bob 还能启动和停止它。', teamRprivate: 'Bob 没有权限了，已打开的连接也已关闭。',
    quotaROk: '还有 {ask} 个 vCPU 的余量。', quotaRuser: '被拒绝。Alice 只剩 4 个 vCPU。', quotaRproject: '被拒绝。项目只剩 6 个 vCPU。', quotaRorg: '被拒绝。组织剩余的 vCPU 不够。',
  },
};
