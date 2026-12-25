// Chinese for the text in index.html (zh), and every sentence that changes while the page is used (live).

export const zh = {
  title: 'Hybridbox：给开发者和 AI 编程智能体的 Linux 沙箱',
  skip: '跳到正文', menu: '目录', navLabel: '页面', langLabel: '语言', osLabel: '操作系统', startLinks: '项目链接',
  nav1: '试一试', nav2: '架构', nav3: '快照', nav4: '团队', nav5: '安全', docs: '文档', console: '控制台',
  copy: '复制', simulation: '模拟演示', more: '更多', moreOutput: '显示全部', yes: '可以', no: '不可以',

  h1: '给开发者和 AI 编程智能体用的 Linux 沙箱，跑在你自己的机器上',
  lead: '每个沙箱是你的 Mac 或 Linux 机器上的一台小虚拟机，智能体可以在里面跑代码、跑测试。它只看得到你给它的文件；没有你的允许，也连不上网。',
  openConsole: '打开控制台', heroTry: '试一个',
  partSecrets: '机密数据', partSeed: '种子盘', partWritable: '可写层', partRoot: '根镜像', partNode: '你的节点',

  useH: '用一个沙箱，从创建到删除', useP: '每一步都显示命令、输出，以及发生变化的部分。', useMore: '其他操作', rNone: '现在还没有沙箱。',
  bCreate: '创建沙箱', bCopyIn: '拷入一个项目', bTest: '运行测试', bFix: '应用智能体的补丁', bSnapshot: '做一份快照', bOutside: '在 /workspace 之外写文件', bStop: '停止', bStart: '重新启动', bResize: '调整规格', bDelete: '删除', bSettings: '节点和规格',
  fNode: '节点', oStudio: 'studio（Linux）', oMac: 'mac-mini（Mac）', fMemory: '内存，MiB', fDisk: '磁盘，GiB',
  useMoreInfo: '图中是用 <code>hbx agent --cow-mode auto</code> 启动的 Linux 节点：沙箱共享根镜像，各有自己的可写层，以及一块存放 SSH 密钥的小种子盘。在 Mac 上，每个沙箱改为拥有自己的系统盘克隆。<code>hbx exec</code> 的输入最大 4 MiB。',

  archH: '整个系统，一共五层', archP: '最上面是你的工具，最下面是你的快照。指向任何东西就能看到它是什么，也可以跟着一个请求往下走。',
  chipLinux: 'Linux 节点', chipMac: 'Mac 节点', chipStore: '快照存储',
  arch_clients: '客户端',
  arch_transport: '传输',
  arch_control: '控制面',
  arch_compute: '计算节点',
  arch_snapshots: '快照',
  archGo_request: '跟着一个请求走', archR_request0: '共五步，从你的终端到沙箱。', archWhat: '跟着什么走', archRoute1: '一个请求', archRoute2: '网络', archRoute3: '一份快照', archApart: '拉开各层',

  netH: '让沙箱用你的网络', netP: '网页流量经你的笔记本和代理出去。目前适用于 Mac 节点上的沙箱，通过 API 设置。',
  netMoreInfo: '创建沙箱时指定 <code>egress_mode: "creator"</code>，把 <code>egress_node_id</code> 设为你的笔记本，并开启 <code>allow_public_internet</code>。代理地址和密码只留在笔记本上。',
  netStop: '停掉 hbx daemon', netR0: '出口开着，沙箱经你的笔记本上网。', netBox: 'Mac 节点上的沙箱', netLaptop: '你的笔记本', netWeb: '互联网',
  netRuler: 'hbx daemon 停止之后，以三分之一的真实速度播放', net200: '200 毫秒：应收到心跳', net650: '650 毫秒：授权作废', net1000: '1,000 毫秒内：全部关闭',

  snapH: '让工作在 Linux 和 Mac 之间搬家', snapP: '快照是 <code>/workspace</code> 里文件的加密副本，可以在另一种系统上用新沙箱打开。',
  snapMoreInfo: '快照里绝不会有：机密数据、SSH 私钥、对系统的改动、挂载在 <code>/data</code> 下的数据、内存和运行中的程序。快照存放在本地目录或兼容 S3 的存储里。',
  snapA: 'Linux 节点，amd64', snapB: 'Mac 节点，arm64', snapB0: '做一份快照', snapR0: '存储还是空的。',

  poolH: '先备好几台空白机器', poolP: '节点可以提前启动几台机器等着。每台只给一个沙箱用，随沙箱一起销毁。默认关闭。', poolBlanks: '空白机器', poolYours: '你的沙箱', poolClaim: '创建沙箱', poolR0: '四台空白机器正在等着。',

  teamH: '把某一个沙箱共享给同事', teamP: '由你决定给到什么程度，随时可以收回。',
  teamMoreInfo: '项目里的每个成员还有一个角色。<b>owner</b> 管理项目里的所有沙箱和成员。<b>operator</b> 可以创建沙箱，使用自己的沙箱。<b>viewer</b> 只能看，也只能获得“查看”权限。',
  teamTable: '各项权限允许做什么', teamAct: '操作', teamView: '查看', teamUse: '使用', teamManage: '管理', teamOwner: '所有者',
  team1: '看状态和操作记录', team2: '运行命令、读写文件', team3: '打开它的服务', team4: '启动和停止', team5: '共享、调整规格、删除',
  teamPick: 'Bob 可以', teamRuse: 'Bob 可以在里面工作。', teamRevoke: '收回权限',
  quotaH: '个人、项目和组织的配额', quotaP: '三级在同一步里一起核对，涵盖沙箱数量、vCPU、内存和磁盘。', quotaAsk: '要申请的 vCPU', quotaROk: '还有 2 个 vCPU 的余量。', quotaProject: '项目', quotaOrg: '组织',
  meterH: '用量按整数计', meterP: 'vCPU 和内存从沙箱就绪时开始计量，快照存储、GPU 和中继字节也会记录。没有价格。',

  secH: '沙箱之间靠什么隔开', secP: '每个沙箱都是一台有自己 Linux 内核的虚拟机，外面还有几道墙。', secTable: 'Linux 节点和 Mac 节点上的隔离', secWall: '隔离',
  sec1: '机器', sec1l: 'Firecracker v1.17.0，基于 KVM', sec1m: 'Apple 虚拟化，经由 Lima 2.2.1', sec2: '进程', sec2l: 'Jailer，每个线程都有 seccomp', sec2m: '禁止联网的 Seatbelt 配置', sec3: '上限', sec3l: 'cgroup v2：CPU、内存、进程数、磁盘速度', sec3m: '固定的 vCPU、内存和磁盘大小', sec4: '网络', sec4l: '独立命名空间，nftables 默认拦截流量', sec4m: '只能走你允许的代理', sec6: '访问', sec6b: '用户通过你的 OIDC 服务登录，节点用双向 TLS，每个连接都要一份最长 5 分钟的签名授权',
  secLimitH: '它防不住什么', secLimitP: '谁控制了节点，谁就能读到上面正在运行的沙箱的内存和文件。机密工作只应放在你控制的节点上。',

  platH: '哪些系统能运行什么', platP: '同一个控制面可以同时使用 Linux 节点和 Mac 节点。Web 控制台在浏览器里打开。', platTable: '支持的系统', platPart: '组件', platMac: 'macOS，Apple 芯片', plat1: 'hbx 和 hbx daemon', plat3: '节点',

  startH: '安装，然后启动一个沙箱', startP: '脚本会对照公布的 SHA-256 校验下载的文件。还没有控制面？<a href="https://github.com/SingularityX-Evolution/hybridbox#quickstart-try-the-control-plane-without-a-vm">快速开始</a>可以在你自己的电脑上跑一个。',
  start1: '登录', start3: '创建沙箱', start4: '在里面运行', start5: '停止它', linkReleases: '版本发布', linkSecurity: '安全策略', linkLicence: 'MIT 许可证',
};

export const live = {
  en: {
    copy: 'Copy', copied: 'Copied', copyByHand: 'Select and copy', moreOutput: 'Show all', lessOutput: 'Show less', rWorking: 'Working…',

    // what the cards say
    partSecrets: 'Secrets', partWorkspace: '/workspace', partSeed: 'Seed disk', partWritable: 'Writable layer', partRoot: 'Root image', partSystem: 'System disk', partNode: 'Your node', xCopyName: 'Snapshot',
    xSecrets: 'In memory only, at /run/sbx-secrets. Gone when the sandbox stops.', xWorkspace: 'Your files, on a disk of their own. It is all that a snapshot copies.', xSeed: 'A small read-only disk with the SSH key and the sandbox id.', xWritable: 'Changes to the system land here, for this sandbox only.', xRoot: 'The Linux system, shared by sandboxes and read-only.', xSystem: 'A clone of the Linux system, for this sandbox only.', xNode: 'A Linux box you own. It runs hbx agent.', xNodeMac: 'A Mac you own. It runs hbx agent.', xCopy: 'An encrypted copy of /workspace.',
    arch_clients: 'Clients', arch_transport: 'Transport', arch_control: 'Control plane', arch_compute: 'Compute nodes', arch_snapshots: 'Snapshots',
    x_clients: 'What you use. It runs on macOS, Linux and Windows.', x_transport: 'Nodes use mutual TLS. Connections run directly or through a relay, and STUN is optional.', x_control: 'Decides who may do what, and keeps the records.', x_compute: 'Your Linux boxes and Macs. hbx agent runs on each.', x_snapshots: 'Copies of /workspace, encrypted with AES-256-GCM. A signed manifest lists the pieces of each.',
    n_laptop: 'hbx', x_laptop: 'The command line, for macOS, Linux and Windows.', n_browser: 'Web console', x_browser: 'Your sandboxes in a browser.', n_daemon: 'hbx daemon', x_daemon: 'Lends the network of your laptop to a sandbox on a Mac node.', n_grant: 'Signed grant', x_grant: 'Opens connections to one sandbox, for up to 5 minutes.', n_relay: 'sbx-relay', x_relay: 'Passes traffic on when there is no direct way.', n_tunnel: 'Egress tunnel', x_tunnel: 'Carries a sandbox’s web traffic to your laptop. If the laptop goes offline, it closes in under one second.',
    n_server: 'hbx control serve', x_server: 'Checks sign-in, role and quota, then gives the node its order.', n_db: 'Database', x_db: 'PostgreSQL in production, SQLite for a local start.', n_ledger: 'Usage ledger', x_ledger: 'Counts what sandboxes use, in whole units.', n_linux: 'Linux node', x_linux: 'Runs sandboxes with Firecracker on KVM.', n_sandbox: 'Sandbox', x_sandbox: 'A virtual machine with its own Linux kernel and disks.', n_pool: 'Warm pool', x_pool: 'Blank machines, started before anyone asks.', n_mac: 'Mac node', x_mac: 'Runs sandboxes with Apple Virtualization.', n_chunks: 'Pieces of /workspace', x_chunks: 'With --parent, only the pieces that changed are stored again.', n_store: 'Snapshot store', x_store: 'A folder or S3-compatible storage.',
    netBox: 'Sandbox on a Mac node', xNetBox: 'Its web traffic can only go into the tunnel.', netLaptop: 'Your laptop', xNetLaptop: 'hbx daemon sends the traffic on, through your network and proxy.', netWeb: 'The internet', xNetWeb: 'Sees your laptop or its proxy.', snapA: 'Linux node, amd64', xSnapA: 'The sandbox “research” works here.', snapB: 'Mac node, arm64', xSnapB: 'A new sandbox opens the same files here.', poolBlanks: 'Blank machines', xBlank: 'No user, no files, no internet access.', poolYours: 'Your sandbox', xYours: 'New identity, new keys, and a /workspace for your files.',
    bTest: 'Run its tests', bTestAgain: 'Run the tests again',
    rForm: '{node}, {cpu} vCPU, {memory} MiB, {disk} GiB.',
    rCreated: 'It is running. By default it has no network.', rCopied: 'The project is in /workspace.', rFailed: 'One of four tests fails.', rFixed: 'The agent’s patch changed one file.', rPassed: 'All four tests pass.',
    rOutside: 'This file is in the writable layer. A snapshot will not include it.', rOutsideMac: 'This file is on the system disk. A snapshot will not include it.',
    rSnapshot: 'An encrypted copy of /workspace is stored.', rStopped: 'The disks are kept. The secrets were only in memory, so they are gone.', rStarted: 'It is running again, with the same files.',
    rResized: 'The next start uses {cpu} vCPU and {memory} MiB.', rDeleted: 'The machine is gone. The work disk stays on the node.',
    wCreate: 'There is no sandbox.', wExists: 'It already exists.', wStart: 'Start it first.', wRunning: 'It is already running.', wStopped: 'It is already stopped.', wStopFirst: 'Stop it first.', wSameSize: 'Choose another vCPU or memory value, then resize.',
    wProject: 'Copy a project in first.', wFixed: 'The patch is already applied.', wTest: 'Run the tests first.', wCopied: 'The project is already there.',

    archTouch: 'Your tools are at the top, your snapshots at the bottom. Tap anything to see what it is, or follow a request down.',
    archGo_request: 'Follow a request', archGo_network: 'Follow the network', archGo_snapshot: 'Follow a snapshot', archNext: 'Next step', archAgain: 'Start over',
    archR_request0: 'Five steps, from your terminal to the sandbox.', archR_request1: 'hbx sends your request and sign-in to the control plane.', archR_request2: 'It checks your role and quota, and records the request.', archR_request3: 'The node starts a machine, or takes a blank one from its pool.', archR_request4: 'The control plane signs a grant for this sandbox. It lasts up to 5 minutes.', archR_request5: 'hbx connects with the grant, directly or through a relay.',
    archR_network0: 'Three steps, for a sandbox on a Mac node.', archR_network1: 'Web traffic can only enter the egress tunnel.', archR_network2: 'The tunnel ends at hbx daemon on your laptop.', archR_network3: 'The daemon sends it on, through your network and proxy.',
    archR_snapshot0: 'Three steps, from Linux to a Mac.', archR_snapshot1: 'The files in /workspace are cut into pieces, compressed and encrypted.', archR_snapshot2: 'The pieces and a signed list go to the store.', archR_snapshot3: 'A new sandbox on a Mac opens them.',

    netStop: 'Stop hbx daemon', netStart: 'Start hbx daemon', netR0: 'Open. The sandbox reaches the internet through your laptop.', netR1: 'The control plane waits for the next heartbeat…', netR2: 'Closed. The sandbox runs on, without a way out.',

    snapB0: 'Take a snapshot', snapB1: 'Open it on the Mac', snapB2: 'Change some files', snapB3: 'Take the next snapshot', snapB4: 'Start over',
    snapR0: 'The store is empty.', snapR1: 'An encrypted copy is in the store.', snapR2: 'A new sandbox on the Mac has the same files.', snapR3: 'The edit touched 3 of the 16 pieces.', snapR4: 'With --parent, only those 3 pieces were stored.',

    poolClaim: 'Create a sandbox', poolDelete: 'Delete it', poolR0: 'Four blank machines are waiting.', poolR1: 'The sandbox took one. The node starts another.', poolR2: 'The pool is back to four.', poolR3: 'Destroyed. It never goes back to the pool.',

    teamRview: 'Bob can look, but not run anything.', teamRuse: 'Bob can work in it.', teamRmanage: 'Bob can also start and stop it.', teamRprivate: 'Bob is out, and his open connections are closed.',
    quotaROk: 'There is room for {ask} more vCPU.', quotaRuser: 'Refused. Alice has only 4 vCPU left.', quotaRproject: 'Refused. The project has only 6 vCPU left.', quotaRorg: 'Refused. The organization has too few vCPU left.',
  },
  zh: {
    copy: '复制', copied: '已复制', copyByHand: '请手动复制', moreOutput: '显示全部', lessOutput: '收起', rWorking: '进行中…',

    partSecrets: '机密数据', partWorkspace: '/workspace', partSeed: '种子盘', partWritable: '可写层', partRoot: '根镜像', partSystem: '系统盘', partNode: '你的节点', xCopyName: '快照',
    xSecrets: '只在内存里，位于 /run/sbx-secrets。沙箱一停就没有了。', xWorkspace: '你的文件，单独一块盘。快照只复制这一部分。', xSeed: '一块只读小盘，存放 SSH 密钥和沙箱编号。', xWritable: '对系统的改动写在这里，只属于这个沙箱。', xRoot: 'Linux 系统，由多个沙箱共享，只读。', xSystem: 'Linux 系统的克隆，只属于这个沙箱。', xNode: '你自己的 Linux 机器，上面运行 hbx agent。', xNodeMac: '你自己的 Mac，上面运行 hbx agent。', xCopy: '/workspace 的加密副本。',
    arch_clients: '客户端', arch_transport: '传输', arch_control: '控制面', arch_compute: '计算节点', arch_snapshots: '快照',
    x_clients: '你使用的工具，可在 macOS、Linux 和 Windows 上运行。', x_transport: '节点用双向 TLS。连接可以直连，也可以走中继，STUN 可选。', x_control: '决定谁能做什么，并留下记录。', x_compute: '你的 Linux 机器和 Mac，每台都运行 hbx agent。', x_snapshots: '/workspace 的副本，用 AES-256-GCM 加密。每份的数据块都列在一份签名清单里。',
    n_laptop: 'hbx', x_laptop: '命令行，可在 macOS、Linux 和 Windows 上使用。', n_browser: 'Web 控制台', x_browser: '在浏览器里管理你的沙箱。', n_daemon: 'hbx daemon', x_daemon: '把你笔记本的网络借给 Mac 节点上的沙箱用。', n_grant: '签名授权', x_grant: '打开通往一个沙箱的连接，最长 5 分钟。', n_relay: 'sbx-relay', x_relay: '无法直连时，由它转送流量。', n_tunnel: '出口隧道', x_tunnel: '把沙箱的网页流量送到你的笔记本。笔记本一旦离线，隧道会在一秒内关闭。',
    n_server: 'hbx control serve', x_server: '核对登录、角色和配额，再给节点下达指令。', n_db: '数据库', x_db: '生产环境用 PostgreSQL，本地试用可用 SQLite。', n_ledger: '用量账本', x_ledger: '以整数记录沙箱用了多少资源。', n_linux: 'Linux 节点', x_linux: '用 Firecracker 和 KVM 运行沙箱。', n_sandbox: '沙箱', x_sandbox: '一台虚拟机，有自己的 Linux 内核和磁盘。', n_pool: '预热池', x_pool: '提前启动好的空白机器。', n_mac: 'Mac 节点', x_mac: '用 Apple 虚拟化运行沙箱。', n_chunks: '/workspace 的数据块', x_chunks: '用 --parent 时，只重新存有变化的数据块。', n_store: '快照存储', x_store: '本地目录或兼容 S3 的存储。',
    netBox: 'Mac 节点上的沙箱', xNetBox: '它的网页流量只能进入隧道。', netLaptop: '你的笔记本', xNetLaptop: 'hbx daemon 用你的网络和代理把流量发出去。', netWeb: '互联网', xNetWeb: '看到的是你的笔记本或它的代理。', snapA: 'Linux 节点，amd64', xSnapA: '沙箱 research 在这里工作。', snapB: 'Mac 节点，arm64', xSnapB: '新沙箱在这里打开同样的文件。', poolBlanks: '空白机器', xBlank: '没有用户和文件，也不能上网。', poolYours: '你的沙箱', xYours: '新身份、新密钥，还有存放你文件的 /workspace。',
    bTest: '运行测试', bTestAgain: '再跑一次测试',
    rForm: '{node}，{cpu} 个 vCPU，{memory} MiB，{disk} GiB。',
    rCreated: '沙箱运行起来了，默认没有网络。', rCopied: '项目已放进 /workspace。', rFailed: '四个测试里有一个没通过。', rFixed: '智能体的补丁改了一个文件。', rPassed: '四个测试全部通过。',
    rOutside: '这个文件在可写层里，快照不会包含它。', rOutsideMac: '这个文件在系统盘上，快照不会包含它。',
    rSnapshot: '/workspace 的加密副本已存好。', rStopped: '磁盘都保留。机密数据只存在于内存，所以没有了。', rStarted: '又运行起来了，文件都在。',
    rResized: '下次启动使用 {cpu} 个 vCPU 和 {memory} MiB。', rDeleted: '机器已删除，工作盘仍留在节点上。',
    wCreate: '还没有沙箱。', wExists: '沙箱已经存在。', wStart: '请先启动它。', wRunning: '它已经在运行。', wStopped: '它已经停止。', wStopFirst: '请先停止它。', wSameSize: '先换一个 vCPU 或内存数值，再调整规格。',
    wProject: '请先拷入一个项目。', wFixed: '补丁已经应用过了。', wTest: '请先运行测试。', wCopied: '项目已经在里面了。',

    archTouch: '最上面是你的工具，最下面是你的快照。点一下任何东西就能看到它是什么，也可以跟着一个请求往下走。',
    archGo_request: '跟着一个请求走', archGo_network: '跟着网络走', archGo_snapshot: '跟着一份快照走', archNext: '下一步', archAgain: '从头再来',
    archR_request0: '共五步，从你的终端到沙箱。', archR_request1: 'hbx 把你的请求和登录身份发给控制面。', archR_request2: '控制面核对角色和配额，并记下这个请求。', archR_request3: '节点启动一台机器，或从预热池里领一台空白的。', archR_request4: '控制面为这个沙箱签发授权，最长 5 分钟有效。', archR_request5: 'hbx 凭授权连上沙箱，直连或经过中继。',
    archR_network0: '共三步，适用于 Mac 节点上的沙箱。', archR_network1: '网页流量只能进入出口隧道。', archR_network2: '隧道的另一头是你笔记本上的 hbx daemon。', archR_network3: 'hbx daemon 用你的网络和代理把流量发出去。',
    archR_snapshot0: '共三步，从 Linux 到 Mac。', archR_snapshot1: '/workspace 里的文件被切成数据块，压缩并加密。', archR_snapshot2: '数据块和一份签名清单送进存储。', archR_snapshot3: 'Mac 上的一个新沙箱打开它们。',

    netStop: '停掉 hbx daemon', netStart: '启动 hbx daemon', netR0: '出口开着，沙箱经你的笔记本上网。', netR1: '控制面在等下一次心跳…', netR2: '已关闭。沙箱照常运行，只是没有出口。',

    snapB0: '做一份快照', snapB1: '在 Mac 上打开', snapB2: '改几个文件', snapB3: '再做一份快照', snapB4: '从头再来',
    snapR0: '存储还是空的。', snapR1: '加密副本已存好。', snapR2: 'Mac 上的新沙箱里是同样的文件。', snapR3: '改动涉及 16 个数据块里的 3 个。', snapR4: '用了 --parent，只存这 3 个数据块。',

    poolClaim: '创建沙箱', poolDelete: '删除它', poolR0: '四台空白机器正在等着。', poolR1: '沙箱领走了一台，节点再启动一台补上。', poolR2: '池里又是四台。', poolR3: '已销毁，绝不放回池里。',

    teamRview: 'Bob 只能看，不能运行任何东西。', teamRuse: 'Bob 可以在里面工作。', teamRmanage: 'Bob 还能启动和停止它。', teamRprivate: 'Bob 没有权限了，已打开的连接也已关闭。',
    quotaROk: '还有 {ask} 个 vCPU 的余量。', quotaRuser: '被拒绝。Alice 只剩 4 个 vCPU。', quotaRproject: '被拒绝。项目只剩 6 个 vCPU。', quotaRorg: '被拒绝。组织剩余的 vCPU 不够。',
  },
};
