use super::router::{ProxyRouter, RuleAction};
use super::{
    connect_direct, log_action, parse_host_port, relay_direct, resolve_action, HANDSHAKE_TIMEOUT,
};
use crate::cli::Mode;
use crate::dns::DnsResolver;
use crate::tunnel::client::TunnelClient;
use bytes::{Bytes, BytesMut};
use std::sync::Arc;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::debug;
use zks_proto::ZksMessage;

const RESP_200_CONNECT: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\r\n";
const RESP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\n\r\n";
const RESP_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\n\r\n";
const RESP_504: &[u8] = b"HTTP/1.1 504 Gateway Timeout\r\n\r\n";

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub struct HttpProxyServer {
    tunnel: TunnelClient,
    router: Option<Arc<ProxyRouter>>,
    resolver: Option<Arc<DnsResolver>>,
    mode: Mode,
}

impl HttpProxyServer {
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

    pub async fn run(self, listener: TcpListener) -> Result<(), BoxError> {
        let server = Arc::new(self);
        loop {
            let (stream, addr) = listener.accept().await?;
            // 本地入站关 Nagle：握手小包/浏览器小请求不再被攒包延迟
            let _ = stream.set_nodelay(true);
            let s = Arc::clone(&server);
            tokio::spawn(async move {
                if let Err(e) = handle_http_connection(
                    stream,
                    s.tunnel.clone(),
                    s.router.clone(),
                    s.resolver.clone(),
                    s.mode.clone(),
                )
                .await
                {
                    debug!("HTTP proxy connection error from {}: {}", addr, e);
                }
            });
        }
    }
}

pub(crate) async fn handle_http_connection(
    stream: TcpStream,
    tunnel: TunnelClient,
    router: Option<Arc<ProxyRouter>>,
    resolver: Option<Arc<DnsResolver>>,
    mode: Mode,
) -> Result<(), BoxError> {
    let mut reader = BufReader::new(stream);

    // 请求头读取限时：只防"连上不发请求"的呆客户端泄漏任务；建连/转发各有
    // 自己的超时，长连接绝不设总超时（否则 30 秒必断流）。
    let head = match timeout(HANDSHAKE_TIMEOUT, read_request_head(&mut reader)).await {
        Ok(Ok(Some(head))) => head,
        // 对端连上就关：静默结束，与旧行为一致
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err("HTTP request head timed out".into()),
    };

    match head {
        RequestHead::Connect(uri) => {
            handle_connect(&uri, reader.into_inner(), tunnel, router, resolver, mode).await
        }
        RequestHead::Forward {
            method,
            uri,
            headers,
            host,
        } => {
            handle_http_forward(
                &method,
                &uri,
                headers,
                host,
                reader.into_inner(),
                tunnel,
                router,
                resolver,
                mode,
            )
            .await
        }
    }
}

/// 请求头读取结果：CONNECT 隧道 vs 普通 HTTP 转发。
enum RequestHead {
    Connect(String),
    Forward {
        method: String,
        uri: String,
        headers: Bytes,
        host: Option<String>,
    },
}

/// 读取并解析请求头（请求行 + 头部字节）。只做字节读取，不做路由/转发。
/// 对端未发任何字节就关闭时返回 `None`。
async fn read_request_head(
    reader: &mut BufReader<TcpStream>,
) -> Result<Option<RequestHead>, BoxError> {
    let mut first_line = String::with_capacity(128);
    if reader.read_line(&mut first_line).await? == 0 {
        return Ok(None);
    }

    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        let _ = reader.get_mut().write_all(RESP_400).await;
        return Err("Invalid HTTP request line".into());
    }

    let method = parts[0].to_string();
    let uri = parts[1].to_string();

    if method.eq_ignore_ascii_case("CONNECT") {
        drain_headers(reader).await?;
        Ok(Some(RequestHead::Connect(uri)))
    } else {
        let (headers, host) = collect_headers_as_bytes(reader).await?;
        Ok(Some(RequestHead::Forward {
            method,
            uri,
            headers,
            host,
        }))
    }
}

async fn handle_connect(
    host_port: &str,
    mut stream: TcpStream,
    tunnel: TunnelClient,
    router: Option<Arc<ProxyRouter>>,
    resolver: Option<Arc<DnsResolver>>,
    mode: Mode,
) -> Result<(), BoxError> {
    let (host, port) = parse_host_port(host_port, 443)?;
    let action = resolve_action(&router, resolver.as_ref(), &host).await;
    log_action(&mode, &action, &host, port);

    match action {
        RuleAction::Reject => {
            stream.write_all(RESP_403).await?;
        }
        RuleAction::Proxy | RuleAction::Named(_) => match tunnel.open_stream(&host, port).await {
            Ok((id, rx)) => {
                stream.write_all(RESP_200_CONNECT).await?;
                tunnel.relay(id, stream, rx).await?;
            }
            Err(e) => {
                stream.write_all(RESP_502).await?;
                return Err(e.into());
            }
        },
        RuleAction::Direct => {
            // 经 DnsResolver 解析（默认隧道），失败即 502，绝不回退系统 DNS
            match connect_direct(
                resolver.as_ref(),
                &host,
                port,
                std::time::Duration::from_secs(5),
            )
            .await
            {
                Ok(target) => {
                    stream.write_all(RESP_200_CONNECT).await?;
                    relay_direct(stream, target).await;
                }
                Err(e) => {
                    debug!("HTTP CONNECT direct {}:{} failed: {}", host, port, e);
                    stream.write_all(RESP_502).await?;
                }
            }
        }
    }
    Ok(())
}

async fn handle_http_forward(
    method: &str,
    uri: &str,
    headers: Bytes,
    host_header: Option<String>,
    mut stream: TcpStream,
    tunnel: TunnelClient,
    router: Option<Arc<ProxyRouter>>,
    resolver: Option<Arc<DnsResolver>>,
    mode: Mode,
) -> Result<(), BoxError> {
    let (host, port, path) = parse_http_target_compat(uri, host_header)?;
    let action = resolve_action(&router, resolver.as_ref(), &host).await;
    log_action(&mode, &action, &host, port);

    match action {
        RuleAction::Reject => {
            stream.write_all(RESP_403).await?;
        }
        RuleAction::Proxy | RuleAction::Named(_) => {
            forward_via_tunnel(&mut stream, method, uri, &headers, tunnel).await?;
        }
        RuleAction::Direct => {
            if let Err(e) = forward_directly(
                &mut stream,
                method,
                &path,
                &headers,
                &host,
                port,
                resolver.as_ref(),
            )
            .await
            {
                debug!("HTTP forward direct {}:{} failed: {}", host, port, e);
                stream.write_all(RESP_502).await?;
            }
        }
    }
    Ok(())
}

async fn forward_via_tunnel(
    stream: &mut TcpStream,
    method: &str,
    uri: &str,
    headers: &Bytes,
    tunnel: TunnelClient,
) -> Result<(), BoxError> {
    // 长时间空闲后连接可能已被对端/中间设备回收：先确保连接可用
    tunnel.ensure_connected().await?;
    let stream_id = tunnel.get_next_stream_id();
    let mut rx = tunnel.register_http_request(stream_id)?;

    tunnel
        .send_message(ZksMessage::HttpRequest {
            stream_id,
            method: method.to_string(),
            url: uri.to_string(),
            headers: std::str::from_utf8(headers).unwrap_or("").to_string(),
            body: Bytes::new(),
        })
        .await?;

    if let Ok(Some(ZksMessage::HttpResponse {
        status,
        headers,
        body,
        ..
    })) = tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv()).await
    {
        let mut resp = BytesMut::new();
        resp.extend_from_slice(format!("HTTP/1.1 {} OK\r\n{}\r\n", status, headers).as_bytes());
        resp.extend_from_slice(&body);
        stream.write_all(&resp).await?;
    } else {
        stream.write_all(RESP_504).await?;
    }
    Ok(())
}

async fn forward_directly(
    client: &mut TcpStream,
    method: &str,
    path: &str,
    headers: &Bytes,
    host: &str,
    port: u16,
    resolver: Option<&Arc<DnsResolver>>,
) -> Result<(), BoxError> {
    let mut target =
        connect_direct(resolver, host, port, std::time::Duration::from_secs(5)).await?;
    let req = format!(
        "{} {} HTTP/1.1\r\n{}Connection: close\r\n\r\n",
        method,
        path,
        std::str::from_utf8(headers).unwrap_or("")
    );
    target.write_all(req.as_bytes()).await?;
    let _ = io::copy_bidirectional(client, &mut target).await;
    Ok(())
}

async fn collect_headers_as_bytes(
    reader: &mut BufReader<TcpStream>,
) -> Result<(Bytes, Option<String>), BoxError> {
    let mut headers = BytesMut::with_capacity(2048);
    let mut host = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }

        if line.to_ascii_lowercase().starts_with("host:") {
            host = Some(line[5..].trim().to_string());
        }

        headers.extend_from_slice(line.as_bytes());
    }

    Ok((headers.freeze(), host))
}

fn parse_http_target_compat(
    uri: &str,
    host_header: Option<String>,
) -> Result<(String, u16, String), BoxError> {
    if uri.starts_with("http://") {
        let s = &uri[7..];
        let (hp, path) = s.split_once('/').unwrap_or((s, "/"));
        let (h, p) = parse_host_port(hp, 80)?;
        return Ok((h, p, path.to_string()));
    }
    let h_val = host_header.ok_or("No host")?;
    let (h, p) = parse_host_port(&h_val, 80)?;
    Ok((h, p, uri.to_string()))
}

async fn drain_headers(reader: &mut BufReader<TcpStream>) -> Result<(), BoxError> {
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok(())
}
