//! TCP + TLS + WebSocket 建连（连接层）。
//!
//! 只负责"把一条 WebSocket 连起来"，不关心隧道协议帧：
//! - 端点解析由调用方完成（cf_ip / endpoint_ip / 系统解析），避免解析环；
//! - `--ech off` 或回退时走 native-tls，ECH 走 rustls；
//! - ECH 失败重试、降级计数在这里完成，`client.rs` 不需要知道细节。

use std::net::IpAddr;
use std::sync::Arc;

use futures_util::{stream::SplitSink, stream::SplitStream, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use tracing::{debug, info, warn};

use super::ech::EchProvider;
use super::state::Result;

pub type TlsStream = MaybeTlsStream<TcpStream>;
pub type WsSink = SplitSink<WebSocketStream<TlsStream>, Message>;
pub type WsSource = SplitStream<WebSocketStream<TlsStream>>;

fn make_native_tls_connector() -> Result<native_tls::TlsConnector> {
    Ok(native_tls::TlsConnector::new()?)
}

/// 连接器选择：`off`/回退走 native-tls，ECH 走 rustls。
enum DialTls<'a> {
    Native,
    Rustls(&'a Arc<rustls::ClientConfig>),
}

pub async fn build_ws_connection(
    url: &str,
    cf_ip: Option<&str>,
    endpoint_ip: Option<IpAddr>,
    ech: Option<&Arc<EchProvider>>,
) -> Result<(WsSink, WsSource)> {
    // ── bootstrap 边界（shoes 哲学）────────────────────────────────────────────
    // 隧道端点（worker 域名）的解析在进入这里之前已经完成：
    //   - cf_ip（PRXYIP）：用户指定的 Cloudflare 优选 IP；
    //   - endpoint_ip：`proxy-server-nameserver` 用字面 IP DoH 解析出的地址；
    // 两者都拿不到时才回退系统 getaddrinfo（残余泄漏，一次性，README 文档化）。
    // 绝不能把 worker 域名交给 dns::DnsResolver —— 那会形成解析循环。
    let (host, port, path_query) = super::parse_ws_url(url).unwrap();

    let resolved_ip = cf_ip.and_then(super::resolve_cf_ip);
    // cf_ip 优先（用户显式指定）；否则用代理端 DNS 解析出的 IP
    let connect_ip = resolved_ip.or_else(|| endpoint_ip.map(|ip| ip.to_string()));

    let host_addr = format!("{}:{}", host, port);
    match &connect_ip {
        Some(ip) => {
            let connect_addr = format!("{}:{}", ip, port);
            info!(
                "Connecting via preferred address: {} -> {}",
                connect_addr, host
            );
            // 优选 IP 可能在 TCP 层就连不上，也可能 TCP 通但 TLS/WS 失败；
            // 两种情况都要回退到域名，否则一个失效 IP 会让重连永远失败。
            match dial_with_ech(&host, &path_query, &connect_addr, ech).await {
                Ok(v) => Ok(v),
                Err(e) => {
                    warn!(
                        "Connect to {} failed ({}), falling back to host {}",
                        connect_addr, e, host
                    );
                    dial_with_ech(&host, &path_query, &host_addr, ech).await
                }
            }
        }
        None => dial_with_ech(&host, &path_query, &host_addr, ech).await,
    }
}

/// 先尝试 ECH，失败时按模式回退/报错。
///
/// - `auto`：配置取不到 / 握手失败 → 回退 native-tls；连续失败后进入降级冷却。
/// - `on`：只允许一次配置刷新重试，绝不降级（fail-closed）。
async fn dial_with_ech(
    host: &str,
    path_query: &str,
    connect_addr: &str,
    ech: Option<&Arc<EchProvider>>,
) -> Result<(WsSink, WsSource)> {
    let Some(provider) = ech else {
        return dial_ws(host, path_query, connect_addr, DialTls::Native).await;
    };

    for attempt in 0..2 {
        let cfg = match provider.client_config(host).await {
            Ok((cfg, info)) => {
                debug!(
                    "ECH config ready for {} (source={}, {} bytes)",
                    host, info.source, info.config_len
                );
                cfg
            }
            Err(e) if provider.is_auto() => {
                // 配置不可用（含降级冷却）在 auto 下是正常路径，不刷 WARN。
                debug!(
                    "ECH config unavailable for {}: {:#}; falling back to native TLS",
                    host, e
                );
                break;
            }
            Err(e) => return Err(e),
        };

        match dial_ws(host, path_query, connect_addr, DialTls::Rustls(&cfg)).await {
            Ok(v) => {
                provider.note_handshake_success().await;
                return Ok(v);
            }
            Err(e) if attempt == 0 => {
                warn!(
                    "ECH handshake failed for {} via {}: {:#}; refreshing config",
                    host, connect_addr, e
                );
                provider.invalidate().await;
            }
            Err(e) => {
                warn!(
                    "ECH handshake still failing for {} via {}: {:#}",
                    host, connect_addr, e
                );
                if !provider.is_auto() {
                    return Err(e);
                }
                // 计一次「整次连接失败」，达到阈值后临时降级为普通 TLS。
                provider.note_handshake_failure().await;
                break;
            }
        }
    }

    dial_ws(host, path_query, connect_addr, DialTls::Native).await
}

/// 用指定地址建立 TCP + TLS + WebSocket 连接（SNI/Host 始终是 worker 域名）。
async fn dial_ws(
    host: &str,
    path_query: &str,
    connect_addr: &str,
    tls: DialTls<'_>,
) -> Result<(WsSink, WsSource)> {
    let tcp = TcpStream::connect(connect_addr).await?;
    // 隧道出口关 Nagle：Connect/DNS/心跳应答等小包不再被攒包延迟
    let _ = tcp.set_nodelay(true);
    let req = format!("wss://{}{}", host, path_query).into_client_request()?;
    let connector = match tls {
        DialTls::Native => tokio_tungstenite::Connector::NativeTls(make_native_tls_connector()?),
        DialTls::Rustls(cfg) => tokio_tungstenite::Connector::Rustls(cfg.clone()),
    };
    let (ws, _) = tokio_tungstenite::client_async_tls_with_config(req, tcp, None, Some(connector))
        .await?;

    // rustls 告诉我们 ECH 的真实结果（native-tls 没有这个概念）。
    if let MaybeTlsStream::Rustls(tls) = ws.get_ref() {
        match tls.get_ref().1.ech_status() {
            rustls::client::EchStatus::Accepted => {
                info!("ECH accepted for {} (outer SNI hidden)", host);
            }
            other => {
                warn!("ECH status for {}: {:?}", host, other);
            }
        }
    }

    Ok(ws.split())
}
