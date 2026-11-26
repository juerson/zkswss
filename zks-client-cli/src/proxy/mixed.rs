use super::http::handle_http_connection;
use super::router::ProxyRouter;
use super::socks5::handle_socks5_connection;
use super::HANDSHAKE_TIMEOUT;
use crate::cli::Mode;
use crate::dns::DnsResolver;
use crate::tunnel::client::TunnelClient;
use std::sync::Arc;
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tracing::{debug, error};

const SOCKS5_VERSION: u8 = 0x05;

pub struct MixedProxyServer {
    tunnel: TunnelClient,
    router: Option<Arc<ProxyRouter>>,
    resolver: Option<Arc<DnsResolver>>,
    mode: Mode,
}

impl MixedProxyServer {
    pub fn new(tunnel: TunnelClient) -> Self {
        Self {
            tunnel,
            router: None,
            resolver: None,
            mode: Mode::Http,
        }
    }

    pub fn with_mode(tunnel: TunnelClient, mode: Mode) -> Self {
        Self {
            tunnel,
            router: None,
            resolver: None,
            mode,
        }
    }

    pub fn with_router(tunnel: TunnelClient, router: Arc<ProxyRouter>) -> Self {
        Self {
            tunnel,
            router: Some(router),
            resolver: None,
            mode: Mode::Http,
        }
    }

    pub fn with_router_and_mode(
        tunnel: TunnelClient,
        router: Arc<ProxyRouter>,
        mode: Mode,
    ) -> Self {
        Self {
            tunnel,
            router: Some(router),
            resolver: None,
            mode,
        }
    }

    /// 接线 DNS 解析器（Direct 分支与 IP 规则判定走它，永不回退系统 DNS）。
    pub fn with_dns_resolver(mut self, resolver: Arc<DnsResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    pub async fn run(
        &self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        loop {
            let (stream, addr) = listener.accept().await?;
            debug!("New mixed proxy connection from {}", addr);
            // 本地入站关 Nagle：握手小包/浏览器小请求不再被攒包延迟
            let _ = stream.set_nodelay(true);

            let tunnel = self.tunnel.clone();
            let router = self.router.clone();
            let resolver = self.resolver.clone();
            let mode = self.mode.clone();

            tokio::spawn(async move {
                // 注意：这里绝不能给 dispatch 包总超时 —— dispatch 会一路走到
                // relay（数据转发），30s 总超时会把所有长连接（keep-alive 的
                // HTTPS、下载、视频）定时杀掉，表现为"断流"。
                // 超时只约束握手字节读取阶段（见 dispatch / HANDSHAKE_TIMEOUT）。
                if let Err(e) = dispatch(stream, tunnel, router, resolver, mode).await {
                    error!("Mixed proxy error from {}: {}", addr, e);
                }
            });
        }
    }
}

async fn dispatch(
    stream: TcpStream,
    tunnel: TunnelClient,
    router: Option<Arc<ProxyRouter>>,
    resolver: Option<Arc<DnsResolver>>,
    mode: Mode,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut first_byte = [0u8; 1];
    // 只探首个字节的读取限时：防呆客户端挂着不发数据
    timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first_byte))
        .await
        .map_err(|_| "peek timed out (no data from client)")?
        .map_err(|_| "Failed to peek first byte")?;

    if first_byte[0] == SOCKS5_VERSION {
        debug!("Detected SOCKS5 protocol");
        handle_socks5_connection(stream, Arc::new(tunnel), router, resolver, mode).await
    } else {
        debug!("Detected HTTP protocol");
        handle_http_connection(stream, tunnel, router, resolver, mode).await
    }
}
