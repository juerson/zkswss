# zkswss

基于zks协议修改，同时删除CLI核心中多余（用不到）的功能，ZKS + WS + TLS + ECH，超低请求数，长连接。

<img src="images\zks-gui.png" />


## zks-core命令行工具（内核）

> zks-core.exe -h

```
Usage: zks-core.exe [OPTIONS] --worker <WORKER>

Options:
  -w, --worker <WORKER>              worker地址，例如：wss://worker.username.workers.dev/session
  -m, --mode <MODE>                  本地代理模式: mixed (http+socks5)、http、socks5 [default: mixed] [possible values: socks5, http, mixed]
  -p, --port <PORT>                  绑定的本机端口 [default: 1080]
  -b, --bind <BIND>                  绑定的本机地址，通常是回环地址 [default: 127.0.0.1]
  -v, --verbose                      是否开启打印详细日志模式
      --auth-token <AUTH_TOKEN>      Worker的身份验证秘密(与服务器的AUTH_TOKEN共享)
      --backup-addrs <BACKUP_ADDRS>  (可选)等同ProxyIP，CF不允许访问的网站，就靠它连接
      --rules-file <RULES_FILE>      (可选)路由规则文件(类clash规则，支持DOMAIN, DOMAIN-SUFFIX, IP-CIDR, IP-CIDR6, GEOIP, RULE-SET) [default: rules.yaml]
      --dns-file <DNS_FILE>          (可选)DNS 配置文件(防泄漏：上游/分域/本地监听器)，不存在时用内置默认(全走隧道) [default: dns.yaml]
      --cf-ip <CF_IP>                (可选)CF优选地址，支持域名，IPv4, IPv4 CIDR，多个值用逗号隔开 [default: r2.dev]
      --ech [<ECH>]                  ECH 模式：off=关闭；auto=尝试，失败回退普通 TLS；on=强制 ECH [default: off] [possible values: off, auto, on]
      --ech-domain <ECH_DOMAIN>      ECH 配置来源域名（默认 Cloudflare 共享 public name） [default: cloudflare-ech.com]
      --ech-doh <ECH_DOH>            获取 ECH 配置使用的 DoH（必须是字面 IP，例如 https://223.5.5.5/dns-query）
      --ech-config <ECH_CONFIG>      手工指定 ECHConfigList（base64）；设置后不再通过 DoH 获取
  -h, --help                         Print help (see more with '--help')
  -V, --version                      Print version
```

## ECH（Encrypted Client Hello）

ECH 把 TLS 握手里的**真实 SNI（worker 域名）**用 Cloudflare 的公钥加密，中间设备/ISP 只能看到 `cloudflare-ech.com` 这类公共名。它只影响「客户端 → Worker」这一跳，代理逻辑、DNS 路由、Worker 代码都无需改动。

| 模式 | 行为 |
|---|---|
| `off`（默认） | 完全不碰 ECH，走原来的 native-tls，行为与旧版本一致 |
| `auto` | 启动时尝试取 ECH 配置；取不到或握手失败就回退普通 TLS。连续失败 3 次后进入 5 分钟降级冷却，冷却期结束自动重试 |
| `on` | 强制 ECH，fail-closed：配置取不到 / 握手失败直接报错退出，不会偷偷降级 |

```powershell
# 推荐实测顺序：先 auto（有回退），确认日志出现 "ECH accepted" 后再用 on
zks-core.exe -w wss://worker.example.workers.dev/session --ech auto -v
zks-core.exe -w wss://worker.example.workers.dev/session --ech on -v
```

配置来源优先级：

1. `--ech-config <base64>`（离线/自建 DoH，进程内永久有效）；
2. Worker 域名自己的 `HTTPS` RR（推荐，域名在 Cloudflare 后台开启了 ECH 即可）；
3. `--ech-domain` 指定的公共配置（默认 `cloudflare-ech.com`，Cloudflare 共享 ECH 配置）。

实现细节：配置按 DNS 记录 TTL 缓存（夹在 30s ~ 6h），失败有 60s 负缓存，并发连接共享一次 DoH 查询（单飞）；证书校验始终使用系统平台校验，**没有**关闭证书验证。详见 `zks-client-cli/src/tunnel/ech.rs`。

## DNS 防泄漏（dns.yaml）

代理路径本身是**域名透传**的：SOCKS5/HTTP 的 host 字符串原样进 `Connect` 帧，由 Worker 远端解析（`zks-proto` 已定义 `DnsQuery`/`DnsResponse` 帧，Worker 侧走 Cloudflare DoH）。`dns.yaml` 解决的是几个**本地系统 DNS** 残留面：

| 泄漏点 | 处理 |
|---|---|
| 路由判定（IP-CIDR/GEOIP 规则） | 域名规则先匹配，命中就**不解析**；只有存在"无 `no-resolve` 的 IP 谓词规则"时才解析，且走 `DnsResolver` |
| **直连目标解析（geo 正确性）** | 路由判定为 DIRECT 的域名用 `direct-nameserver`（国内 DoH）解析，CDN 返回本地节点；PROXY/未知用 `nameserver`（默认 `tunnel://`，与出口一致） |
| Direct 分支连接 | 域名一律经 `DnsResolver` 解析出真实 IP 再**并行竞速**连接；解析失败 → 拒绝（fail-closed），**绝不回退系统 DNS** |
| 隧道端点 bootstrap | 先用 `proxy-server-nameserver`（字面 IP DoH）解析 worker 域名；拿不到才回退系统解析。`default-nameserver` 只接受**字面 IP 的 DoH**，配置期校验，杜绝引导递归 |

### 为什么需要 `direct-nameserver`

`tunnel://` 本身没有泄漏：Worker 用 Cloudflare DoH 解析，权威服务器看到的是 Cloudflare POP，不是你的 IP。但**解析位置和连接出口必须一致**：

- 代理流量从 Worker 出口出去 → 用隧道 DNS 解析，一致。
- 直连（国内）流量从本地出去 → 却用香港 POP 解析，CDN 会返回海外/非最优节点 → 国内站点慢、甚至白页面。

所以直连目标改用国内 DoH。代价是**国内 DoH 能看到你的真实 IP 和查询域名**（本地 ISP 看不到，但阿里/腾讯能看到）——这是 clash/mihomo 的默认行为，换来 CN 域名的 geo 正确性。

### 配置示例（`zks-client-binary/dns.yaml`）

```yaml
listen: "127.0.0.1:1053"          # 注释掉则不开监听器
ipv6: false                        # AAAA 查询回空 NOERROR
default-nameserver:
  - "https://223.5.5.5/dns-query"  # 必须是字面 IP DoH
proxy-server-nameserver:           # 解析 worker 域名（缺省同 default-nameserver）
  - "https://223.5.5.5/dns-query"
nameserver:
  - "tunnel://"                    # 代理/未知目标：DnsQuery 帧 → Worker DoH
direct-nameserver:                 # 路由判定 DIRECT：国内 DoH（geo 正确）
  - "https://223.5.5.5/dns-query"
nameserver-policy:                 # 可选分域覆盖（优先级最高）
#  "+.cn": "https://223.5.5.5/dns-query"
fallback-system: false             # 上游全败不回退系统 DNS（默认安全）
```

- 支持的上游：`tunnel://`（推荐，全程 WSS）、`https://<IP>/dns-query`（DoH over TCP）、`system://`（显式选择系统解析，不防泄漏）。
- `--cf-ip`（默认 `r2.dev`）优先于 `proxy-server-nameserver`：给出优选地址时不再解析 worker 域名。想用后者避免系统 DNS 看到 worker 域名，把 `--cf-ip` 置空（`--cf-ip=""`）。
- `nameserver-policy` 的值可写单个字符串或列表；`https://...#任意片段`（mihomo 的"经代理"写法）等价映射为 `tunnel://`；`geosite:`/`rule-set:` 键不支持（无内置数据库），请改用 `direct-nameserver`。
- 缓存只存成功答案（NXDOMAIN/NODATA/SERVFAIL 不缓存），并发同域查询 singleflight 合并；结果过禁区守卫（`198.18.0.0/15` 等，防 fake-ip 回灌解析环）。
- 本地监听器同时开 UDP/TCP。NXDOMAIN/NODATA 原样回传（不再一律 SERVFAIL），避免浏览器反复重试拖慢首屏。把系统 DNS 指向 `127.0.0.1:1053`（或路由器/单应用设置）即可让整机走防泄漏路径；不配置 `listen` 时只服务内核自身的路由判定与 Direct 连接。

### 与路由规则的分工

`rules.yaml` 里的 IP 规则建议都加 `no-resolve`（示例配置已这样写）：

```yaml
- RULE-SET,cncidr,DIRECT,no-resolve
- GEOIP,CN,DIRECT,no-resolve
```

这样路由判定**完全不触发 DNS**；只有 Direct 连接真正需要 IP 时才按路由解析一次（并缓存）。反之，去掉 `no-resolve` 会让未命中域名规则的请求多一次 DNS 查询（仍按路由选 direct/tunnel，不泄漏，但有延迟）。

### 残余泄漏（如实说明）

1. **bootstrap**：隧道端点（worker 域名）优先用 `proxy-server-nameserver`（字面 IP DoH）解析；只有它不可用或未配置时才回退系统 DNS。`cf_ip` 请尽量填字面 IP/CIDR。这是"先有隧道还是先有 DNS"的结构性先后问题，业界（clash/mihomo 的 `proxy-server-nameserver`）同样存在。
2. **监听器需要系统 DNS 指向它才生效**；不改系统设置时，只有内核自身的路由判定与 Direct 连接受保护。
3. **不拦截加密 DNS**（DoH/DoT/QUIC 自带 DNS）：应用自己直连 `1.1.1.1:443` 或走 DoH 时，本客户端无法看到域名。
4. 上游 DoH 端点若配置成域名，引导阶段会解析一次：优先用 `default-nameserver`（默认内置 `https://223.5.5.5/dns-query`）；只有它不可用且显式清空时才会退回系统解析，并打印警告。
5. **规则集下载**（`rule-providers` 的 `type: http`）在启动/刷新时由系统 DNS 解析一次 provider 域名（如 `cdn.jsdelivr.net`）；这是配置自身的依赖，不涉及用户访问的目标域名。

## 关于ZKS

**ZKS (Zero-Knowledge Swarm，零知识群蜂)** 是一种下一代通信协议，旨在泛在监控和审查时代提供隐蔽且不可破解的隐私保护。

与容易被深度数据包检测 (DPI) 识别的传统 VPN 不同，ZKS 采用了以下技术：

- **Wasif-Vernam 密码**：一种新型、高性能的基于 XOR（异或）的流密码，并具有强制性的密钥轮换机制。
- **熵税 (Entropy Tax)**：一种用于生成稳健随机数的去中心化机制。
- **群蜂拓扑 (Swarm Topology)**：一种点对点 (P2P) 网状网络，其中每个节点都可以充当客户端、中继或出口。
- **协议拟态 (Protocol Mimicry)**：使流量特征与合法的 HTTPS/TLS 流量完全一致，难以区分。

> 这是原作者的介绍的，本项目不是完全体，有的东西没有用到，没有那么厉害，不要指望提供完好的隐蔽且不可破解的隐私保护。
>
> 作者主页：https://github.com/cswasif
>
> 协议主页：https://github.com/zks-protocol
>
> 代码摘取：https://github.com/zks-protocol/zks-vpn

