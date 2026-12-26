/* hybridbox application relationship diagrams. */
(() => {
  'use strict';
  const i18n = window.HybridI18n;
  const t = (source) => i18n ? i18n.t(source) : source;
  i18n?.register({
    "Coding / 代码与研究": "Coding / Research",
    "Python · Node · 开发工具链": "Python · Node · Developer tools",
    "草稿 / Git 工作树": "Drafts / Git worktree",
    "研究数据 / 产物": "Research data / Outputs",
    "协作 Agent": "Peer Agent",
    "研究 / 验证 Sandbox": "Research / Validation",
    "外部 API": "External APIs",
    "代码与环境可恢复，数据通过挂载继续访问。": "Restore code and tools, then reconnect to mounted data.",
    "Computer Use / 桌面操作": "Computer Use / Desktop",
    "远程访问 / 人工接管": "Remote access / Takeover",
    "Linux 桌面 · 浏览器进程": "Linux desktop · Browser",
    "临时下载 / 输出": "Downloads / Outputs",
    "协作 Sandbox": "Peer Sandbox",
    "辅助工具 / 协作节点": "Tools / Collaborators",
    "公网服务": "Internet",
    "登录态按策略持久化；审计日志另行外部留存。": "Keep approved sessions; retain audit logs outside the VM.",
    "Agent Runtime / 通用任务": "Agent Runtime / Tasks",
    "任务执行 · 工具调用": "Tasks · Tool calls",
    "临时文件 / 会话": "Temp files / Sessions",
    "其他 Agent": "Peer Agent",
    "A2A / ANP 适配入口": "A2A / ANP adapters",
    "Memory、Knowledge、Skills 随权限接入新环境。": "Mount Memory, Knowledge and Skills in authorized environments.",
    "：Sandbox 与数据、凭证和网络的关系": ": Sandbox, data, credentials and networking",
    "：Sandbox 及三条访问路径": ": Sandbox and three access paths",
    "宿主机内运行隔离 VM。应用进入 Agent 进程，进程使用独立工作区和 FUSE 存储 挂载。数据读写通往外部分布式存储。Vault 向挂载客户端提供限定凭证，向 API 代理提供上游密钥；API 请求经出口网关与指定公网 IP 到达服务。tailcat 将获授权的其他 Sandbox 连接起来。Snapshot 用于兼容环境恢复。": "An isolated VM runs on each host. Apps launch Agent processes with a dedicated workspace and FUSE storage mounts. Data is read from and written to external distributed storage. Vault provides scoped credentials to mount clients and upstream keys to the API proxy. API requests reach services through the egress gateway and a designated public IP. tailcat connects authorized peer Sandboxes. Snapshots restore compatible environments. ",
    "桌面与会话操作事件单独发送到外部审计存储，独立于 VM 生命周期保留。": "Desktop and session events are sent separately to an external audit store, retained independently of the VM lifecycle.",
    "宿主提供算力 · 工具与依赖在 VM 内": "Host provides compute · Tools stay inside the VM",
    "独立运行边界": "Isolated runtime",
    "启动 / 进入": "Launch / Enter",
    "文件读写": "File I/O",
    "访问 /data": "Access /data",
    "FUSE 挂载点": "FUSE mount",
    "tailcat · 授权互联": "tailcat · Authorized peers",
    "其他节点上的": "On another host",
    "独立 Sandbox": "Isolated Sandbox",
    "API 请求": "API request",
    "API / 出口网关": "API / Egress gateway",
    "身份校验 · 凭证代理": "Identity · Key proxy",
    "指定 IP": "Fixed IP",
    "Vault / 凭证服务": "Vault / Credentials",
    "上游密钥 · 访问授权": "Upstream keys · Grants",
    "上游密钥": "API key",
    "限定凭证": "Scoped token",
    "数据读写": "Data I/O",
    "Cookies 按权限保留": "Protected cookies",
    "按权限读写": "Authorized I/O",
    "外部分布式存储": "Distributed storage",
    "操作事件": "Events",
    "外部审计存储": "External audit store",
    "桌面 / 会话事件 · 独立于 VM 保留": "Desktop / Session events · Retained outside the VM",
    "Snapshot + 持久数据 → 在兼容节点重建 / 恢复": "Snapshot + Persistent data → Restore on compatible nodes",
    "凭证授权": "Credentials",
    "网络请求": "Network",
    "先在 Mac、Linux 或云宿主机上启动独立 Sandbox。应用与 Agent 在 VM 内运行。路径一：VM 挂载点通过 FUSE 访问 FUSE 存储；路径二：Vault 为挂载签发限定凭证，为 API 代理提供上游密钥；路径三：Sandbox 通过 tailcat 访问获授权的其他 Sandbox，或经出口网关和指定公网 IP 访问外部 API。": "Start an isolated Sandbox on a Mac, Linux or cloud host. Apps and Agents run inside the VM. Path one: the VM uses FUSE mounts to access FUSE storage. Path two: Vault issues scoped mount credentials and supplies upstream keys to the API proxy. Path three: tailcat connects authorized Sandboxes, while the egress gateway routes external API calls through a designated public IP. ",
    "桌面操作产生的会话事件单独写入 VM 外的审计存储。": "Desktop session events are written separately to an audit store outside the VM.",
    "独立工作区 · 数据挂载 · 运行环境": "Workspace · Data mounts · Runtime",
    "从 Sandbox 出发，看清每一条路径": "Follow each path from the Sandbox",
    "01 / 数据访问": "01 / DATA ACCESS",
    "FUSE 挂载": "FUSE mount",
    "读写": "I/O",
    "共享数据": "Shared data",
    "研究数据 / 产物按权限访问": "Authorized research data and outputs",
    "Browser profile / Cookies 按权限保留": "Protected browser profiles and cookies",
    "桌面操作": "Desktop",
    "会话事件": "Session events",
    "事件": "Events",
    "审计存储": "Audit log",
    "VM 外保留": "Outside VM",
    "02 / 凭证使用": "02 / CREDENTIALS",
    "密钥保管": "Key storage",
    "授权": "Grant",
    "访问服务": "Service",
    "代理 / 令牌": "Proxy / Token",
    "挂载：限定凭证；API：代理保管上游密钥": "Mounts: scoped tokens. API keys stay in the proxy.",
    "03 / 网络与公网": "03 / NETWORK & EGRESS",
    "Agent 进程": "Agent process",
    "授权互联": "Authorized",
    "请求": "Request",
    "网关": "Gateway",
    "Snapshot + 持久数据 → 兼容环境恢复": "Snapshot + Data → Compatible restore"
});
  const scenes = {
    research: {
      name: 'Coding / 代码与研究', app: 'VS Code Server · JupyterLab', appDetail: 'Editor and terminal', runtime: 'Research / Coding Agent', runtimeDetail: 'Python · Node · 开发工具链',
      workspace: 'Workspace', local: '草稿 / Git 工作树', data: '研究数据 / 产物', peer: '协作 Agent', peerDetail: '研究 / 验证 Sandbox', api: 'Git / LLM', apiDetail: '外部 API',
      state: '代码与环境可恢复，数据通过挂载继续访问。'
    },
    team: {
      name: 'Computer Use / 桌面操作', app: 'VNC · Browser · SSH', appDetail: '远程访问 / 人工接管', runtime: 'Computer Use Agent', runtimeDetail: 'Linux 桌面 · 浏览器进程',
      workspace: 'Workspace', local: '临时下载 / 输出', data: 'Browser profile', peer: '协作 Sandbox', peerDetail: '辅助工具 / 协作节点', api: 'Web / API', apiDetail: '公网服务',
      state: '登录态按策略持久化；审计日志另行外部留存。'
    },
    agent: {
      name: 'Agent Runtime / 通用任务', app: 'Codex · Hermes · Custom', appDetail: 'Harness / Agent Runtime', runtime: 'Agent / Tool processes', runtimeDetail: '任务执行 · 工具调用',
      workspace: 'Workspace', local: '临时文件 / 会话', data: 'Memory / Knowledge', peer: '其他 Agent', peerDetail: 'A2A / ANP 适配入口', api: 'LLM / Tools', apiDetail: '外部 API',
      state: 'Memory、Knowledge、Skills 随权限接入新环境。'
    }
  };
  const color = { compute: '#28332e', data: '#557665', credentials: '#b47c35', network: '#c9512f' };
  const esc = (s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
  const text = (x, y, value, cls = '', anchor = 'start') => `<text x="${x}" y="${y}" class="${cls}" text-anchor="${anchor}">${esc(t(value))}</text>`;
  function edge(prefix, id, d, kind, label, x, y, extra = '') {
    return `<g class="relation-part relation-edge ${kind}" data-flow="${kind}" id="${prefix}-${id}"><path d="${d}" fill="none" stroke="${color[kind]}" stroke-width="1.7" ${kind === 'credentials' ? 'stroke-dasharray="5 5"' : ''} marker-end="url(#${prefix}-${kind})" ${extra}/>${label ? text(x,y,label,'edge-label','middle') : ''}</g>`;
  }
  function node(prefix, id, x, y, w, h, title, subtitle, flows, type = '') {
    return `<g class="relation-part relation-node ${type}" data-flow="${flows}" id="${prefix}-${id}"><rect x="${x}" y="${y}" width="${w}" height="${h}" rx="3" class="node-frame"/>${text(x+16,y+27,title,'node-title')}${subtitle ? text(x+16,y+49,subtitle,'relation-node-detail') : ''}</g>`;
  }
  function defs(prefix) {
    return `<defs>${Object.entries(color).map(([kind,c]) => `<marker id="${prefix}-${kind}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M1 1 L7 4 L1 7" stroke="${c}" stroke-width="1.5" fill="none"/></marker>`).join('')}</defs><style>
      text{font-family:"Avenir Next","PingFang SC","Microsoft YaHei",sans-serif;fill:#28332e;stroke:none;font-size:14px;font-weight:400}
      .node-title{font-size:17px;font-weight:600}.relation-node-detail{font-size:13px;fill:#59695c}.edge-label{font-size:13px;paint-order:stroke;stroke:#f8f7f1;stroke-width:6;stroke-linejoin:round}
      .node-frame{fill:#f8f7f1;stroke:#aebbaa;stroke-width:1.1}.runtime .node-frame{fill:#e8ede3;stroke:#557665}.apps .node-frame{fill:#f8f7f1;stroke:#9cac9b}.vault .node-frame{fill:#f2ebdf;stroke:#c6aa7e}.gateway .node-frame{fill:#f8ede5;stroke:#ce967c}.storage .node-frame{fill:#e9eee4;stroke:#8fa38d}
      .host-outline{fill:none;stroke:#b8c2b2;stroke-width:1.2;stroke-dasharray:5 5}.vm-outline{fill:#f1f3eb;stroke:#778d77;stroke-width:1.3}.overline{font-size:13px;letter-spacing:1.5px;fill:#667565}.boundary-label{font-size:14px;font-weight:600;fill:#557665}.quiet{fill:#667565;font-size:13px}.network .edge-label{fill:#b54b2d}.data .edge-label{fill:#496c58}.credentials .edge-label{fill:#94611f}.compute .edge-label{fill:#4c5a4e}
      .snapshot-note{fill:#667565;font-size:13px}.legend-label{font-size:13px;fill:#59695c}.mobile text{font-size:14px}.mobile .node-title{font-size:16px}.mobile .relation-node-detail{font-size:14px}.mobile .edge-label{font-size:14px}.mobile .quiet{font-size:14px}.mobile .route-heading{font-size:15px;font-weight:600}.mobile .number{font-size:14px;fill:#667565}
      .diagram-en .node-title{font-size:16px}.diagram-en.mobile .node-title{font-size:14px}.diagram-en.mobile .relation-node-detail{font-size:12px}.diagram-en.mobile .quiet{font-size:12px}.diagram-en.mobile .route-heading{font-size:14px}
    </style>`;
  }
  function desktop(key, s) {
    const p = `rel-${key}-desktop`;
    const audit = key === 'team';
    const height = audit ? 750 : 650;
    return `<svg class="relationship-svg relationship-desktop${i18n?.language === 'en' ? ' diagram-en' : ''}" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1120 ${height}" role="img" aria-labelledby="${p}-title ${p}-desc">
      <title id="${p}-title">${esc(t(s.name))}${esc(t('：Sandbox 与数据、凭证和网络的关系'))}</title><desc id="${p}-desc">${esc(t('宿主机内运行隔离 VM。应用进入 Agent 进程，进程使用独立工作区和 FUSE 存储 挂载。数据读写通往外部分布式存储。Vault 向挂载客户端提供限定凭证，向 API 代理提供上游密钥；API 请求经出口网关与指定公网 IP 到达服务。tailcat 将获授权的其他 Sandbox 连接起来。Snapshot 用于兼容环境恢复。'))}${audit ? esc(t('桌面与会话操作事件单独发送到外部审计存储，独立于 VM 生命周期保留。')) : ''}</desc>
      ${defs(p)}
      <rect width="1120" height="${height}" fill="#f8f7f1" stroke="none" data-graph-role="background"/>
      <rect data-graph-role="container" class="host-outline" x="24" y="38" width="470" height="523" rx="5"/>
      ${text(46,65,'HOST / Mac · Linux · Cloud','overline')}${text(46,87,'宿主提供算力 · 工具与依赖在 VM 内','quiet')}
      <rect data-graph-role="container" class="vm-outline" x="52" y="110" width="414" height="426" rx="4"/>
      ${text(76,135,'VM / SANDBOX','boundary-label')}${text(446,135,'独立运行边界','quiet','end')}
      ${node(p,'applications',80,158,358,65,s.app,s.appDetail,'compute','apps')}
      ${edge(p,'app-runtime','M259 223 V265','compute','启动 / 进入',312,248)}
      ${node(p,'runtime',80,265,358,72,s.runtime,s.runtimeDetail,'compute data credentials network','runtime')}
      ${edge(p,'local-io','M170 337 V430','data','文件读写',129,386)}
      ${edge(p,'mounted-io','M350 337 V430','data','访问 /data',397,386)}
      ${node(p,'workspace',80,430,170,66,s.workspace,s.local,'compute data','storage')}
      ${node(p,'mount',278,430,160,66,'FUSE storage client','FUSE 挂载点','data credentials','storage')}
      ${edge(p,'peer-link','M438 285 H552 V129 H680','network','tailcat · 授权互联',601,115)}
      ${node(p,'peer',680,95,200,68,s.peer,s.peerDetail,'network')}
      ${text(902,122,'其他节点上的','quiet')}${text(902,145,'独立 Sandbox','quiet')}
      ${edge(p,'api-request','M438 314 H604 V275 H680','network','API 请求',552,302)}
      ${node(p,'gateway',680,235,200,80,'API / 出口网关','身份校验 · 凭证代理','network credentials','gateway')}
      ${edge(p,'public-request','M880 275 H948','network','指定 IP',914,261)}
      ${node(p,'upstream',948,235,148,80,s.api,s.apiDetail,'network')}
      ${node(p,'vault',680,365,200,70,'Vault / 凭证服务','上游密钥 · 访问授权','credentials','vault')}
      ${edge(p,'upstream-secret','M780 365 V315','credentials','上游密钥',829,344)}
      ${edge(p,'mount-grant','M680 400 H580 V447 H438','credentials','限定凭证',624,388)}
      ${edge(p,'data-read-write','M438 473 H632 V520 H680','data','数据读写',533,495)}
      ${node(p,'shared-data',680,485,200,75,'FUSE storage',s.data,'data','storage')}
      ${text(900,511,key === 'agent' ? '+ Skills' : key === 'team' ? 'Cookies 按权限保留' : '按权限读写','quiet')}
      ${text(900,534,'外部分布式存储','quiet')}
      ${audit ? `${edge(p,'audit-events','M80 318 H12 V627 H80','data','操作事件',46,614)}${node(p,'audit-store',80,590,358,74,'外部审计存储','桌面 / 会话事件 · 独立于 VM 保留','data','storage')}` : ''}
      <g class="relation-part" data-flow="compute data">${text(52,audit ? 708 : 590,'Snapshot + 持久数据 → 在兼容节点重建 / 恢复','snapshot-note')}${text(52,audit ? 731 : 613,s.state,'snapshot-note')}</g>
      <g aria-hidden="true"><path d="M680 600 H705" stroke="${color.data}" stroke-width="1.7"/>${text(712,604,'数据读写','legend-label')}<path d="M802 600 H827" stroke="${color.credentials}" stroke-width="1.7" stroke-dasharray="5 5"/>${text(834,604,'凭证授权','legend-label')}<path d="M924 600 H949" stroke="${color.network}" stroke-width="1.7"/>${text(956,604,'网络请求','legend-label')}</g>
    </svg>`;
  }
  function mobile(key, s) {
    const p = `rel-${key}-mobile`;
    const auditOffset = key === 'team' ? 110 : 0;
    const mobileApp = key === 'research' ? 'VS Code Server / JupyterLab' : key === 'team' ? 'VNC / Browser / SSH' : 'Codex / Hermes / Custom';
    return `<svg class="relationship-svg relationship-mobile mobile${i18n?.language === 'en' ? ' diagram-en' : ''}" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 ${1020 + auditOffset}" role="img" aria-labelledby="${p}-title ${p}-desc">
      <title id="${p}-title">${esc(t(s.name))}${esc(t('：Sandbox 及三条访问路径'))}</title><desc id="${p}-desc">${esc(t('先在 Mac、Linux 或云宿主机上启动独立 Sandbox。应用与 Agent 在 VM 内运行。路径一：VM 挂载点通过 FUSE 访问 FUSE 存储；路径二：Vault 为挂载签发限定凭证，为 API 代理提供上游密钥；路径三：Sandbox 通过 tailcat 访问获授权的其他 Sandbox，或经出口网关和指定公网 IP 访问外部 API。'))}${auditOffset ? esc(t('桌面操作产生的会话事件单独写入 VM 外的审计存储。')) : ''}</desc>${defs(p)}
      <rect width="360" height="${1020 + auditOffset}" fill="#f8f7f1" stroke="none" data-graph-role="background"/>
      <rect data-graph-role="container" class="host-outline" x="12" y="18" width="336" height="328" rx="5"/>
      ${text(28,45,'HOST / Mac · Linux · Cloud','overline')}
      <rect data-graph-role="container" class="vm-outline" x="28" y="68" width="304" height="260" rx="4"/>
      ${text(46,94,'VM / SANDBOX','boundary-label')}
      ${node(p,'applications',46,114,268,62,mobileApp,s.appDetail,'compute','apps')}
      ${edge(p,'app-runtime','M180 176 V216','compute','启动 / 进入',235,201)}
      ${node(p,'runtime',46,216,268,62,s.runtime,s.runtimeDetail,'compute data credentials network','runtime')}
      ${text(48,308,'独立工作区 · 数据挂载 · 运行环境','quiet')}
      ${text(20,385,'从 Sandbox 出发，看清每一条路径','route-heading')}
      <g class="relation-part" data-flow="data">${text(20,428,'01 / 数据访问','route-heading')}${node(p,'mount',20,450,115,66,'VM /data','FUSE 挂载','data credentials','storage')}${edge(p,'data-read-write','M135 482 H222','data','读写',178,469)}${node(p,'shared-data',222,450,118,66,'FUSE storage','共享数据','data','storage')}${text(20,543,key === 'research' ? '研究数据 / 产物按权限访问' : key === 'team' ? 'Browser profile / Cookies 按权限保留' : 'Memory / Knowledge / Skills','quiet')}${auditOffset ? `${node(p,'audit-source',20,558,115,66,'桌面操作','会话事件','data')}${edge(p,'audit-events','M135 590 H222','data','事件',178,577)}${node(p,'audit-store',222,558,118,66,'审计存储','VM 外保留','data','storage')}` : ''}</g>
      <g class="relation-part" data-flow="credentials" transform="translate(0 ${auditOffset})">${text(20,590,'02 / 凭证使用','route-heading')}${node(p,'vault',20,612,115,66,'Vault','密钥保管','credentials','vault')}${edge(p,'credential-use','M135 644 H222','credentials','授权',178,631)}${node(p,'credential-target',222,612,118,66,'访问服务','代理 / 令牌','credentials','vault')}${text(20,705,'挂载：限定凭证；API：代理保管上游密钥','quiet')}</g>
      <g class="relation-part" data-flow="network" transform="translate(0 ${auditOffset})">${text(20,754,'03 / 网络与公网','route-heading')}${node(p,'peer-source',20,776,115,66,'Sandbox','Agent 进程','network')}${edge(p,'peer-link','M135 808 H222','network','tailcat',178,794)}${node(p,'peer',222,776,118,66,'其他 Agent','授权互联','network')}
      ${node(p,'api-source',20,883,92,66,'请求','Sandbox','network')}${edge(p,'api-request','M112 916 H138','network','',0,0)}${node(p,'gateway',138,883,90,66,'网关','指定 IP','network credentials','gateway')}${edge(p,'public-request','M228 916 H254','network','',0,0)}${node(p,'upstream',254,883,86,66,key === 'team' ? 'Web' : 'API','公网服务','network')}
      </g>${text(20,991+auditOffset,'Snapshot + 持久数据 → 兼容环境恢复','quiet')}
    </svg>`;
  }
  window.HybridRelationships = {
    render(key) {
      const selected = Object.hasOwn(scenes, key) ? key : 'research';
      const s = scenes[selected];
      return `<div class="relationship-map" data-focus="all" data-scenario="${selected}">${desktop(selected,s)}${mobile(selected,s)}</div>`;
    }
  };
})();
