# Sandbox 受控出网

Mac VM 仍使用原来的宿主 Seatbelt 网络隔离。公网访问经过另一条独立通路：

```text
guest curl / Git HTTPS / apt
  → guest 127.0.0.1:3128
  → 已固定 SSH 主机密钥的反向转发
  → 宿主 0600 Unix socket（0700 私有目录）
  → Agent HTTP 代理检查
  → 公网 HTTP:80 / HTTPS CONNECT:443
```

代理在宿主执行 DNS 解析，检查全部地址后连接已核验的数字 IP，不把目标域名再次交给拨号器解析。连接建立后再检查实际远端地址。混合公网/私网 DNS 结果、DNS 失败、IPv4/IPv6 特殊地址、回环、私网、链路本地、云元数据、宿主网卡地址和配置的保护地址都会被拒绝。解析受保护公网域名得到的地址也被拒绝，因此不能通过 IP 或别名访问同一入口。

这提供 HTTP 代理及 CONNECT TCP 隧道，不做 TLS 解密；HTTPS 验证仍由 guest 客户端执行。CONNECT 仅允许 443，但代理不声称能识别加密隧道内的应用协议。不支持 UDP、SSH 22 或任意端口。没有为宿主设置公开代理监听，也不继承宿主 HTTP_PROXY 凭证。

## 使用

新终端自动读取代理环境。已经打开的终端执行：

```sh
source /etc/profile.d/sbx-egress.sh
curl -fsSL --max-time 60 -o /dev/null https://example.com/
```

Agent 配置 `/etc/profile.d/sbx-egress.sh`、`/etc/environment` 中的六个代理变量，以及专属 apt 配置。其他环境变量和用户 dotfiles 保留。API exec 同样提供默认代理变量；客户端可以选择不用代理，但无法绕过宿主直连限制。

## 节点策略

使用 `hbx agent --egress-policy /absolute/private/egress-policy.json` 启用。文件须为 0600 普通文件，例如：

```json
{
  "deny_hosts": ["control.example.com"],
  "deny_cidrs": ["203.0.113.10/32"]
}
```

域名和地址仅作示例。请填写实际保护的入口。受保护公网域名每次建立连接都会重新解析，解析失败时拒绝出网。CLI 新节点安装会保护控制台、控制面和 relay 域名，重试会保留管理员增加的保护项。

宿主网卡地址可以自动识别；NAT 后未配置域名的公网入口、额外公网 DNAT 地址、特殊地址转换前缀无法仅靠本机网卡完整推断，必须由节点管理员补充 deny_hosts / deny_cidrs。私有 API、公司数据源另走明确授权的服务或存储通道，不应关闭整个地址校验来访问。

## 生命周期与限制

- 每台 VM 独立代理与 SSH 转发。默认最多 32 个并发客户端连接，CONNECT 最长 30 分钟，普通 HTTP 请求最长 10 分钟；重新连接会重新检查 DNS 和策略。
- VM generation、期望状态、访问授权和节点控制策略决定是否允许出网。撤权、停止或策略过期由独立的一秒检查器关闭现有连接，不必等长时间的 VM 生命周期操作完成。
- Agent 退出、SSH 断连和 VM 重启后，旧通道关闭；正常重新纳管时恢复，不把控制面离线解释成 VM 已停止。
- 代理启动、SSH 握手/转发/会话初始化和 guest 配置失败均清理已创建的通道。启用出网的 VM 不会在配置失败时误报 Ready。
- 关闭代理不会清空已有 guest 代理环境；这些变量会指向不可用的回环端点，保持失败关闭。禁用策略后可按需移除上述专属配置，不能通过放开 VM 底层网络代替修复。
