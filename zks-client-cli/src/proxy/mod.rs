pub mod http;
pub mod mixed;
pub mod mrs;
pub mod router;
pub mod socks5;

use crate::cli::Mode;
use crate::dns::DnsResolver;
use router::{ProxyRouter, RuleAction};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tracing::{debug, error, info};

/// 去掉 SOCKS5 读出的 IPv6 方括号（`[::1]` → `::1`）。
pub fn normalize_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// 协议握手（纯字节读取阶段）限时：防止"连上不发包"的呆客户端/端口扫描
/// 挂着不动的连接泄漏任务。
///
/// 只约束"读到目标地址/请求头"为止。路由判定、建连、数据转发各有自己的
/// 超时；**数据转发绝不设总超时** —— 否则所有长连接（keep-alive 的 HTTPS、
/// 下载、视频）都会被定时杀掉，表现为"30 秒必断流"。
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// 路由判定（防泄漏关键路径）。
///
/// 顺序（shoes `rules/mod.rs` 哲学）：
/// 1. 域名规则命中 → 直接返回，**不触发任何 DNS**；
/// 2. 目标是字面 IP → 走 IP 规则（无需解析）；
/// 3. 只有存在"无 no-resolve 的 IP 谓词规则"时才解析域名；
/// 4. 解析走 `DnsResolver`（默认 tunnel://），失败则保留域名规则结果 ——
///    绝不回退系统 DNS。
pub async fn resolve_action(
    router: &Option<Arc<ProxyRouter>>,
    resolver: Option<&Arc<DnsResolver>>,
    host: &str,
) -> RuleAction {
    let Some(r) = router else {
        return RuleAction::Proxy;
    };
    let host = normalize_host(host);

    if let Some(action) = r.route_domain_opt(host) {
        return action;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return r.route_ip(&ip);
    }

    if !r.needs_ip_resolution() {
        return r.default_action.clone();
    }

    let Some(resolver) = resolver else {
        debug!(
            "routing: no DNS resolver wired, keeping domain rules result for {}",
            host
        );
        return r.default_action.clone();
    };

    match resolver.resolve(host).await {
        Ok(ips) => {
            for ip in &ips {
                if let Some(action) = r.route_ip_opt(ip) {
                    debug!("routing: {} resolved to {} -> IP rule", host, ip);
                    return action;
                }
            }
            r.default_action.clone()
        }
        Err(e) => {
            // fail-closed：隧道断开/上游失败时，绝不静默改用系统 DNS。
            debug!(
                "routing: DNS resolution for {} failed ({}), keeping domain rules result",
                host, e
            );
            r.default_action.clone()
        }
    }
}

/// Direct 分支连接：域名必须经 `DnsResolver` 解析，失败即拒绝（fail-closed）。
///
/// - 字面 IP / localhost → 不触发 DNS；
/// - 其它域名 → resolver（按路由选 direct-nameserver / tunnel://）；
///   没接线 resolver 时直接拒绝，绝不 `TcpStream::connect((host, port))`
///   走系统解析。
/// - 多个地址**并行竞速**（happy eyeballs 简化版）：geo 不符的第一个 IP
///   不再拖住整个连接，避免 10s 干等变白屏。
pub async fn connect_direct(
    resolver: Option<&Arc<DnsResolver>>,
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> Result<TcpStream, String> {
    use futures_util::stream::{FuturesUnordered, StreamExt};

    let host = normalize_host(host);

    let ips: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else if host.eq_ignore_ascii_case("localhost") {
        // 本地回环：绝不该把 localhost 送去远端 DoH
        vec![
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ]
    } else {
        let Some(resolver) = resolver else {
            return Err(format!(
                "direct connect to {} refused: DNS resolver not wired (fail-closed)",
                host
            ));
        };
        resolver
            .resolve(host)
            .await
            .map_err(|e| format!("direct connect resolve {}: {}", host, e))?
    };

    if ips.is_empty() {
        return Err(format!("no address for {}", host));
    }

    let mut pending = ips
        .into_iter()
        .map(|ip| async move {
            match timeout(
                connect_timeout,
                TcpStream::connect(SocketAddr::new(ip, port)),
            )
            .await
            {
                Ok(Ok(stream)) => {
                    // 直连出口也关 Nagle：交互式流量（TLS 握手小包、SSH）最多可省 200ms
                    let _ = stream.set_nodelay(true);
                    Ok(stream)
                }
                Ok(Err(e)) => Err(format!("connect {}: {}", ip, e)),
                Err(_) => Err(format!("connect {}: timed out", ip)),
            }
        })
        .collect::<FuturesUnordered<_>>();

    let mut last_err = None;
    while let Some(result) = pending.next().await {
        match result {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| format!("no address for {}", host)))
}

pub fn log_action(mode: &Mode, action: &RuleAction, host: &str, port: u16) {
    match action {
        RuleAction::Proxy => info!("{} 🌐 PROXY  {}:{}", mode.display_name(), host, port),
        RuleAction::Direct => info!("{} 🚀 DIRECT {}:{}", mode.display_name(), host, port),
        RuleAction::Reject => error!("{} ❌ REJECT {}:{}", mode.display_name(), host, port),
        RuleAction::Named(n) => info!("{} 🏷️  {} {}:{}", mode.display_name(), n, host, port),
    }
}

pub fn parse_host_port(
    host_port: &str,
    default_port: u16,
) -> Result<(String, u16), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(inner) = host_port.strip_prefix('[') {
        let end = inner.find(']').ok_or("Invalid IPv6 address: missing ']'")?;
        let host = inner[..end].to_string();
        let port = inner
            .get(end + 2..)
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Ok((host, port));
    }
    let mut parts = host_port.rsplitn(2, ':');
    match (parts.next(), parts.next()) {
        (Some(port_str), Some(host)) => {
            Ok((host.to_string(), port_str.parse().unwrap_or(default_port)))
        }
        _ => Ok((host_port.to_string(), default_port)),
    }
}

pub async fn relay_direct(client: TcpStream, target: TcpStream) {
    let (mut cr, mut cw) = client.into_split();
    let (mut tr, mut tw) = target.into_split();
    tokio::select! {
        _ = tokio::io::copy(&mut cr, &mut tw) => {}
        _ = tokio::io::copy(&mut tr, &mut cw) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::guard::Guard;
    use crate::dns::policy::Policy;
    use crate::dns::resolver::{DnsResolver, UpstreamEntry};
    use crate::dns::upstream::Upstream;
    use crate::dns::DnsResult;
    use futures_util::future::BoxFuture;
    use hickory_proto::op::{Message, MessageType, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingUpstream {
        ip: Ipv4Addr,
        calls: Arc<AtomicUsize>,
    }

    impl Upstream for CountingUpstream {
        fn exchange<'a>(&'a self, query: Vec<u8>) -> BoxFuture<'a, DnsResult<Vec<u8>>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let req = Message::from_vec(&query).unwrap();
                let q = req.queries().first().unwrap().clone();
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_response_code(ResponseCode::NoError);
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A(self.ip)),
                ));
                Ok(resp.to_vec().unwrap())
            })
        }

        fn describe(&self) -> String {
            "counting://".to_string()
        }
    }

    fn resolver(ip: Ipv4Addr) -> (Arc<DnsResolver>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let upstream = CountingUpstream {
            ip,
            calls: calls.clone(),
        };
        let entries = vec![UpstreamEntry::Wire(Box::new(upstream))];
        let r = DnsResolver::from_parts(
            false,
            false,
            Policy::new(&[]),
            vec![],
            entries,
            Guard::new(Guard::default_ranges()),
        );
        (Arc::new(r), calls)
    }

    #[tokio::test]
    async fn domain_rule_match_does_not_resolve() {
        let router = Arc::new(
            ProxyRouter::from_plain_str(
                "DOMAIN-SUFFIX,a.com,DIRECT\nIP-CIDR,1.1.1.0/24,PROXY\nFINAL,PROXY",
            )
            .unwrap(),
        );
        let (res, calls) = resolver(Ipv4Addr::new(1, 1, 1, 1));

        let action = resolve_action(&Some(router), Some(&res), "www.a.com").await;
        assert_eq!(action, RuleAction::Direct);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "domain match must not resolve"
        );
    }

    #[tokio::test]
    async fn ip_rule_without_no_resolve_uses_resolver_result() {
        let router = Arc::new(
            ProxyRouter::from_plain_str("IP-CIDR,1.1.1.0/24,DIRECT\nFINAL,PROXY").unwrap(),
        );
        let (res, calls) = resolver(Ipv4Addr::new(1, 1, 1, 9));

        let action = resolve_action(&Some(router), Some(&res), "unmatched.example").await;
        assert_eq!(action, RuleAction::Direct);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolution_failure_keeps_default_action() {
        let router = Arc::new(
            ProxyRouter::from_plain_str("IP-CIDR,1.1.1.0/24,DIRECT\nFINAL,PROXY").unwrap(),
        );
        // 构造一个必然失败的 upstream：返回禁区地址 → guard 报错
        let calls = Arc::new(AtomicUsize::new(0));
        let upstream = CountingUpstream {
            ip: Ipv4Addr::new(198, 18, 0, 1),
            calls: calls.clone(),
        };
        let entries = vec![UpstreamEntry::Wire(Box::new(upstream))];
        let res = Arc::new(DnsResolver::from_parts(
            false,
            false,
            Policy::new(&[]),
            vec![],
            entries,
            Guard::new(Guard::default_ranges()),
        ));

        let action = resolve_action(&Some(router), Some(&res), "blocked.example").await;
        assert_eq!(action, RuleAction::Proxy, "fail-closed keeps FINAL action");
    }

    #[tokio::test]
    async fn direct_literal_ip_bypasses_resolver() {
        let (res, calls) = resolver(Ipv4Addr::new(9, 9, 9, 9));
        // 端口 1 必然连接失败，但关键是没有触发 DNS
        let err = connect_direct(Some(&res), "127.0.0.1", 1, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn direct_without_resolver_fails_closed() {
        let err = connect_direct(None, "example.com", 80, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(err.contains("fail-closed"), "unexpected: {}", err);
    }
}
