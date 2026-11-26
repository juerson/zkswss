//! 隧道客户端：协议帧 API + 连接生命周期。
//!
//! 本文件只保留 `TunnelClient` 的公开行为（流/HTTP/DNS/重连/看门狗），
//! 细节按职责拆在同级模块，改代码时先看这里的分工：
//! - `state`：共享状态、重连退避、所有可调常量；
//! - `transport`：TCP + TLS + WebSocket 建连（含 ECH 回退）；
//! - `io`：reader / writer 帧分发任务；
//! - `ech`：ECH 配置获取与缓存。

use bytes::{Bytes, BytesMut};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex as StdMutex, RwLock as StdRwLock,
    },
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::timeout,
};
use tracing::{debug, info, warn};
use zks_proto::{StreamId, ZksMessage};

use super::ech::EchProvider;
use super::io::spawn_io_tasks;
use super::state::{
    is_tunnel_down_message, is_tunnel_down_reason, reconnect_delay, AnyError, ConnectionHealth,
    HttpResponseMap, PendingDnsMap, PendingMap, ReconnectState, Result, StreamMap, StreamState,
    MAX_INFLIGHT_DNS, CONNECT_TIMEOUT, DNS_TIMEOUT, RECONNECT_STABLE_AFTER, RECONNECT_TIMEOUT,
    RECONNECT_WAIT_BUDGET, STALE_AFTER, SUPERVISOR_INTERVAL, TUNNEL_DOWN_REASON_CLOSED,
    TUNNEL_DOWN_REASON_RECONNECTING,
};
use super::transport::build_ws_connection;

// -----------------------------------------------------------------------------
// 类型：
// -----------------------------------------------------------------------------

/// `try_open_stream` 的失败原因。
///
/// 区分它俩的意义：`TunnelDown` 发生在 `ConnectSuccess` 之前，客户端还没向
/// 目标发过任何字节，换一条新流重试是安全的；`Fatal` 是目标不可达 / Worker
/// 拒绝 / 超时，重试只会放大问题。
enum StreamOpenError {
    TunnelDown(String),
    Fatal(String),
}

impl std::fmt::Display for StreamOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamOpenError::TunnelDown(e) | StreamOpenError::Fatal(e) => f.write_str(e),
        }
    }
}

// -----------------------------------------------------------------------------
// 认证模块：
// -----------------------------------------------------------------------------
mod auth_bridge {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub fn generate_nonce() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{:016x}", now)
    }

    pub fn generate_token(secret: &str) -> String {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let nonce = generate_nonce();
        let signature = compute_hmac(secret, timestamp, &nonce);
        format!("{}:{}:{}", timestamp, nonce, signature)
    }

    fn compute_hmac(secret: &str, timestamp: u64, nonce: &str) -> String {
        let combined = format!("{}:{}:{}", timestamp, nonce, secret);
        let mut h1 = DefaultHasher::new();
        secret.hash(&mut h1);
        let key_hash = h1.finish();
        let mut h2 = DefaultHasher::new();
        combined.hash(&mut h2);
        key_hash.hash(&mut h2);
        format!("{:016x}{:016x}", key_hash, h2.finish())
    }
}

/// DNS 帧 request_id 分配：独立计数器，截断到 u16
/// （Worker 侧 `handle_dns(ws, request_id as u16, ...)` 以 u16 回显）。
fn allocate_dns_request_id(counter: &AtomicU32) -> u32 {
    counter.fetch_add(1, Ordering::SeqCst) & 0xFFFF
}

// -----------------------------------------------------------------------------
// 隧道客户端实现
// -----------------------------------------------------------------------------
#[derive(Clone)]
pub struct TunnelClient {
    /// 控制帧通道（Connect/Close/DNS/HttpRequest/Ping）。
    /// 与数据通道分离，避免大流量上传把 DNS/Connect 挤在队列后面，
    /// 从而出现"隧道活着但 Connect 超时"的假象。
    sender: Arc<StdRwLock<mpsc::Sender<ZksMessage>>>,
    /// 数据帧通道（Data），容量有限，起背压作用。
    data_sender: Arc<StdRwLock<mpsc::Sender<ZksMessage>>>,
    next_stream_id: Arc<AtomicU32>,
    next_dns_id: Arc<AtomicU32>,
    streams: StreamMap,
    pending_connections: PendingMap,
    pending_http_requests: HttpResponseMap,
    pending_dns: PendingDnsMap,
    /// 限制同时发往 Worker 的 DNS 查询数量：Worker 是 Durable Object，
    /// 每个 DNS 查询都会占一个 DoH 子请求；并发太多会挤占 Connect 的额度。
    dns_slots: Arc<tokio::sync::Semaphore>,
    auth_token: Option<String>,
    backup_addrs: Vec<zks_proto::BackupAddr>,
    url: String,
    cf_ip: Option<String>,
    /// `proxy-server-nameserver` 预解析出的 worker 端点地址（可选）。
    /// 连接失败会回退系统解析（见 `build_ws_connection`）。
    endpoint_ip: Option<IpAddr>,
    /// 可选 ECH 提供者；`None` 表示 `--ech off`。
    ech: Option<Arc<EchProvider>>,
    io_handles: Arc<StdMutex<(tokio::task::AbortHandle, tokio::task::AbortHandle)>>,
    /// 由 IO 任务维护的真实连接状态（reader/writer 退出即置 false）。
    health: Arc<ConnectionHealth>,
    /// 重连单飞 + 全局退避：所有请求共享，避免重连风暴。
    reconnect: Arc<tokio::sync::Mutex<ReconnectState>>,
}

impl TunnelClient {
    pub async fn connect_ws(url: &str) -> Result<Self> {
        Self::connect_ws_with_options(url, None, vec![], None, None, None).await
    }

    pub async fn connect_ws_with_options(
        url: &str,
        auth_token: Option<String>,
        backup_addrs: Vec<zks_proto::BackupAddr>,
        cf_ip: Option<String>,
        endpoint_ip: Option<IpAddr>,
        ech: Option<Arc<EchProvider>>,
    ) -> Result<Self> {
        info!("Connecting to ZKS-Tunnel Worker at {}", url);
        let (write, read) =
            build_ws_connection(url, cf_ip.as_deref(), endpoint_ip, ech.as_ref()).await?;
        info!("WebSocket connected");

        let (sender_tx, control_rx) = mpsc::channel(64);
        let (data_tx, data_rx) = mpsc::channel(128);
        let streams = Arc::new(StdMutex::new(HashMap::new()));
        let pending_connections = Arc::new(StdMutex::new(HashMap::new()));
        let pending_http_requests = Arc::new(StdMutex::new(HashMap::new()));
        let pending_dns = Arc::new(StdMutex::new(HashMap::new()));
        let health = ConnectionHealth::new(true);

        let handles = spawn_io_tasks(
            write,
            read,
            sender_tx.clone(),
            control_rx,
            data_rx,
            streams.clone(),
            pending_connections.clone(),
            pending_http_requests.clone(),
            pending_dns.clone(),
            health.clone(),
        );

        Ok(Self {
            sender: Arc::new(StdRwLock::new(sender_tx)),
            data_sender: Arc::new(StdRwLock::new(data_tx)),
            next_stream_id: Arc::new(AtomicU32::new(1)),
            next_dns_id: Arc::new(AtomicU32::new(1)),
            streams,
            pending_connections,
            pending_http_requests,
            pending_dns,
            dns_slots: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_DNS)),
            auth_token,
            backup_addrs,
            url: url.to_string(),
            cf_ip,
            endpoint_ip,
            ech,
            io_handles: Arc::new(StdMutex::new(handles)),
            health,
            reconnect: Arc::new(tokio::sync::Mutex::new(ReconnectState::default())),
        })
    }

    /// 真实连接状态：由 reader/writer 任务维护。
    ///
    /// 不能只看 `sender.is_closed()`：reader 退出（对端 Close / 读错误 /
    /// 长时间静默被回收）时 writer 可能还活着，sender 仍显示"未关闭"。
    pub async fn is_connected(&self) -> bool {
        self.health.is_connected() && !self.get_sender().is_closed()
    }

    fn get_sender(&self) -> mpsc::Sender<ZksMessage> {
        self.sender.read().unwrap().clone()
    }

    fn get_data_sender(&self) -> mpsc::Sender<ZksMessage> {
        self.data_sender.read().unwrap().clone()
    }

    /// 后台看门狗：隧道一断就立刻重连，而不是等下一个请求来触发。
    ///
    /// 没有它时，每次 CF/Worker 掐断 WebSocket 都会"浪费"一个用户请求：
    /// 那个请求先撞上死隧道报错，才轮到 `ensure_connected` 重连。
    /// 有了它，断线后 2s 内就开始重连，浏览器重试时隧道通常已经好了。
    pub fn spawn_supervisor(&self) -> tokio::task::JoinHandle<()> {
        let client = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SUPERVISOR_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // 第一次 tick 立即返回，跳过（刚连上，没必要查）
            ticker.tick().await;

            loop {
                ticker.tick().await;
                if client.is_connected().await {
                    continue;
                }
                debug!("supervisor: tunnel is down, reconnecting proactively");
                // ensure_connected 内部已有单飞 + 指数退避，失败只记日志
                let _ = client.ensure_connected().await;
            }
        })
    }

    /// 确保连接可用；断开时**全局节流**重连。
    ///
    /// 关键点：
    /// - 同一时刻只允许一次握手（持锁），避免并发重连互相 abort；
    /// - 失败后按指数退避（500ms → 30s，带抖动）限制**全局**尝试频率，
    ///   不会因为 50 个并发请求就握手 450 次；
    /// - 退避窗口内的请求默认立刻失败（fail-fast），只有重试点在
    ///   `RECONNECT_WAIT_BUDGET` 内才短暂等待；这样 DNS 不会泄漏、也不会堆积。
    pub async fn ensure_connected(&self) -> Result<()> {
        if self.is_connected().await {
            return Ok(());
        }

        loop {
            let mut state = self.reconnect.lock().await;
            // 等锁期间可能已被别的任务重连成功
            if self.is_connected().await {
                return Ok(());
            }

            let now = Instant::now();
            if let Some(at) = state.next_attempt_at {
                if at > now {
                    let wait = at - now;
                    if wait > RECONNECT_WAIT_BUDGET {
                        return Err(format!(
                            "tunnel unavailable (next reconnect in {:.1}s)",
                            wait.as_secs_f64()
                        )
                        .into());
                    }
                    // 下一个重试点很近：让调用方等它，而不是立刻报错
                    drop(state);
                    tokio::time::sleep(wait).await;
                    continue;
                }
            }

            let attempt = state.failures + 1;
            info!("Connection lost, reconnecting (attempt {})...", attempt);
            return match self.try_reconnect().await {
                Ok(()) => {
                    let now = Instant::now();
                    // "连上就掉"（例如对端限流/拒绝）不能清零退避，否则会
                    // 每 500ms 重连一次，表现为反复成功又反复失败。
                    let flapped = state
                        .last_success_at
                        .map(|t| now.duration_since(t) < RECONNECT_STABLE_AFTER)
                        .unwrap_or(false);
                    if flapped {
                        state.failures = attempt;
                        let delay = reconnect_delay(attempt);
                        state.next_attempt_at = Some(now + delay);
                        warn!(
                            "Reconnected but previous connection was short-lived; keeping backoff (next attempt in {:.1}s)",
                            delay.as_secs_f64()
                        );
                    } else {
                        state.failures = 0;
                        state.next_attempt_at = None;
                        info!("Reconnected successfully");
                    }
                    state.last_success_at = Some(now);
                    Ok(())
                }
                Err(e) => {
                    state.failures = attempt;
                    let delay = reconnect_delay(attempt);
                    state.next_attempt_at = Some(Instant::now() + delay);
                    warn!(
                        "Reconnect attempt {} failed: {} (next attempt in {:.1}s)",
                        attempt,
                        e,
                        delay.as_secs_f64()
                    );
                    Err(format!("reconnect failed: {}", e).into())
                }
            };
        }
    }

    async fn try_reconnect(&self) -> Result<()> {
        // 先标记断开并中止旧 IO 任务；旧任务若被 abort，不会执行收尾逻辑，
        // 所以这里主动失败所有挂起请求，避免调用方干等超时。
        self.health.mark_dead();
        {
            let lock = self.io_handles.lock().unwrap();
            lock.0.abort();
            lock.1.abort();
        }
        self.fail_pending(TUNNEL_DOWN_REASON_RECONNECTING);

        // 给握手加超时：优选 IP / 域名可能落到黑洞地址，不能无限等
        let (write, read) = match timeout(
            RECONNECT_TIMEOUT,
            build_ws_connection(
                &self.url,
                self.cf_ip.as_deref(),
                self.endpoint_ip,
                self.ech.as_ref(),
            ),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                return Err(format!(
                    "WebSocket handshake timed out after {:?}",
                    RECONNECT_TIMEOUT
                )
                .into())
            }
        };
        let (new_sender_tx, control_rx) = mpsc::channel(64);
        let (new_data_tx, data_rx) = mpsc::channel(128);

        let handles = spawn_io_tasks(
            write,
            read,
            new_sender_tx.clone(),
            control_rx,
            data_rx,
            self.streams.clone(),
            self.pending_connections.clone(),
            self.pending_http_requests.clone(),
            self.pending_dns.clone(),
            self.health.clone(),
        );

        *self.sender.write().unwrap() = new_sender_tx;
        *self.data_sender.write().unwrap() = new_data_tx;
        *self.io_handles.lock().unwrap() = handles;
        self.health.mark_connected();
        Ok(())
    }

    /// 失败/清空所有挂起请求（连接断开时调用）。
    fn fail_pending(&self, reason: &str) {
        for (_, tx) in self.pending_connections.lock().unwrap().drain() {
            let _ = tx.send(Err(reason.to_string()));
        }
        for (_, tx) in self.pending_dns.lock().unwrap().drain() {
            let _ = tx.send(Err(reason.to_string()));
        }
        self.pending_http_requests.lock().unwrap().clear();
        self.streams.lock().unwrap().clear();
    }

    /// 请求超时后判断是否应认定连接已死：
    /// 只有在"最近一次收帧已超过 STALE_AFTER"时才标记断开，避免把
    /// 上游 DoH/目标连接慢误判成隧道断开。
    fn mark_dead_if_stale(&self) {
        if self.health.is_stale() {
            warn!(
                "Tunnel appears stale (no frames for >{:?}), marking disconnected",
                STALE_AFTER
            );
            self.health.mark_dead();
            let lock = self.io_handles.lock().unwrap();
            lock.0.abort();
            lock.1.abort();
        }
    }

    pub async fn open_stream(
        &self,
        host: &str,
        port: u16,
    ) -> Result<(StreamId, mpsc::Receiver<Bytes>)> {
        self.open_stream_with_options(
            host,
            port,
            self.auth_token.clone(),
            self.backup_addrs.clone(),
        )
        .await
    }

    pub async fn open_stream_with_options(
        &self,
        host: &str,
        port: u16,
        auth_secret: Option<String>,
        backup_addrs: Vec<zks_proto::BackupAddr>,
    ) -> Result<(StreamId, mpsc::Receiver<Bytes>)> {
        // 不再在这里套 with_retry：重试由 ensure_connected 的全局退避统一控制，
        // 否则每个请求都会重复握手（N 个请求 × 3 次重试 = 重连风暴）。
        //
        // 唯一要重试的情况：**握手期间隧道断了**。这时 `ConnectSuccess` 还没到，
        // 客户端一个字节的目标数据都没发出去，换新流重试完全安全 —— 而直接把
        // "Connection failed: tunnel closed" 抛给浏览器，就是一次网页加载失败。
        let mut retried = false;
        loop {
            self.ensure_connected().await?;
            match self
                .try_open_stream(host, port, auth_secret.clone(), backup_addrs.clone())
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(StreamOpenError::TunnelDown(e)) if !retried => {
                    retried = true;
                    self.health.mark_dead();
                    info!(
                        "Tunnel died while opening {}:{} ({}); reconnecting and retrying once",
                        host, port, e
                    );
                }
                Err(StreamOpenError::TunnelDown(e)) => {
                    return Err(format!("Connection failed: {}", e).into())
                }
                Err(StreamOpenError::Fatal(e)) => return Err(e.into()),
            }
        }
    }

    async fn try_open_stream(
        &self,
        host: &str,
        port: u16,
        auth_secret: Option<String>,
        backup_addrs: Vec<zks_proto::BackupAddr>,
    ) -> Result<(StreamId, mpsc::Receiver<Bytes>), StreamOpenError> {
        let auth = auth_secret
            .or_else(|| self.auth_token.clone())
            .map(|s| auth_bridge::generate_token(&s));

        let backups = if backup_addrs.is_empty() {
            self.backup_addrs.clone()
        } else {
            backup_addrs
        };

        let stream_id = self.get_next_stream_id();
        let (tx, rx) = mpsc::channel(256);

        self.streams
            .lock()
            .unwrap()
            .insert(stream_id, StreamState { tx });

        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending_connections
            .lock()
            .unwrap()
            .insert(stream_id, resp_tx);

        if let Err(e) = self
            .get_sender()
            .send(ZksMessage::Connect {
                stream_id,
                host: host.to_string(),
                port,
                auth_token: auth,
                backup_addrs: backups,
            })
            .await
        {
            self.cleanup_stream(stream_id);
            self.health.mark_dead();
            return Err(StreamOpenError::TunnelDown(format!(
                "send Connect failed: {}",
                e
            )));
        }

        match timeout(CONNECT_TIMEOUT, resp_rx).await {
            Ok(Ok(Ok(()))) => {
                debug!("Opened stream {} to {}:{}", stream_id, host, port);
                Ok((stream_id, rx))
            }
            Ok(Ok(Err(e))) => {
                self.cleanup_stream(stream_id);
                if is_tunnel_down_reason(&e) {
                    // 隧道在等待 ConnectSuccess 期间断了：可以安全重试
                    Err(StreamOpenError::TunnelDown(e))
                } else {
                    // Worker 明确拒绝（目标不可达等）：连接本身是好的，不标记断开
                    Err(StreamOpenError::Fatal(format!("Connection failed: {}", e)))
                }
            }
            Ok(Err(_)) => {
                // 应答端（reader）已消失：连接已死
                self.cleanup_stream(stream_id);
                self.health.mark_dead();
                Err(StreamOpenError::TunnelDown(
                    "connection aborted (reader exited)".to_string(),
                ))
            }
            Err(_) => {
                self.cleanup_stream(stream_id);
                // 告诉 Worker 放弃这个流，避免它稍后连上后一直挂着（孤儿连接）。
                // 用 try_send：控制通道满时也不能阻塞在这里。
                let _ = self.get_sender().try_send(ZksMessage::Close { stream_id });
                // 诊断：区分"隧道静默死亡"与"Worker 迟迟不回报 ConnectSuccess"
                warn!(
                    "Connect {}:{} timed out after {:?} (last tunnel frame: {:?})",
                    host,
                    port,
                    CONNECT_TIMEOUT,
                    self.health.last_rx_age()
                );
                let was_stale = self.health.is_stale();
                self.mark_dead_if_stale();
                if was_stale {
                    // 隧道已经静默太久：这也属于"没发出任何数据"，可以重试
                    Err(StreamOpenError::TunnelDown(format!(
                        "connection timed out after {:?}",
                        CONNECT_TIMEOUT
                    )))
                } else {
                    Err(StreamOpenError::Fatal(format!(
                        "Connection timed out: {}:{}",
                        host, port
                    )))
                }
            }
        }
    }

    pub async fn relay(
        &self,
        stream_id: StreamId,
        local: TcpStream,
        mut rx: mpsc::Receiver<Bytes>,
    ) -> Result<()> {
        let (mut read_half, mut write_half) = local.into_split();
        let sender = self.get_data_sender();
        let sender_for_close = self.get_sender();
        let streams = self.streams.clone();

    let local_to_tunnel = async move {
        // 32 KiB 读块：更少的 WS 帧 = 更少的协议开销与 writer 轮询；
        // read_buf 会在需要时自动扩容，这里只是初始容量。
        let mut buf = BytesMut::with_capacity(32 * 1024);
            loop {
                match read_half.read_buf(&mut buf).await {
                    Ok(0) => {
                        debug!("Local EOF for stream {}", stream_id);
                        break;
                    }
                    Ok(_) => {
                        let payload = buf.split().freeze();
                        if sender
                            .send(ZksMessage::Data { stream_id, payload })
                            .await
                            .is_err()
                        {
                            debug!("Tunnel sender closed for stream {}", stream_id);
                            break;
                        }
                    }
                    Err(e) => {
                        debug!("Local read error for stream {}: {}", stream_id, e);
                        break;
                    }
                }
            }
        };

        let tunnel_to_local = async move {
            while let Some(data) = rx.recv().await {
                if let Err(e) = write_half.write_all(&data).await {
                    debug!("Local write error for stream {}: {}", stream_id, e);
                    break;
                }
            }
            debug!("Tunnel receiver closed for stream {}", stream_id);
        };

        tokio::select! {
            _ = local_to_tunnel => {}
            _ = tunnel_to_local => {}
        }

        let _ = sender_for_close.send(ZksMessage::Close { stream_id }).await;
        streams.lock().unwrap().remove(&stream_id);
        debug!("Stream {} relay completed", stream_id);
        Ok(())
    }

    pub async fn ping(&self) -> Result<()> {
        self.get_sender().send(ZksMessage::Ping).await?;
        Ok(())
    }

    /// 通过隧道发送一条 DNS 查询（原始 wire 报文），返回 Worker DoH 的响应报文。
    ///
    /// request_id 使用独立计数器且截断到 u16 —— Worker 侧以 u16 回显
    /// (`zks-worker/src/session.rs` `handle_dns(ws, request_id as u16, ...)` )，
    /// 客户端保持 id ≤ 0xFFFF 即可与挂起表精确关联。
    /// 超时 `DNS_TIMEOUT`（8s）：DNS 是页面加载的第一跳，宁可快速失败让
    /// 上层重试，也不要把整页拖住；隧道断开时立即失败（防泄漏：DNS 不回退
    /// 系统解析）。
    ///
    /// 若失败原因是"隧道刚断"，会自动重连并重试一次 —— DNS 是页面加载的第一跳，
    /// 它失败就等于整个页面失败。
    pub async fn dns_exchange(&self, query: Vec<u8>) -> Result<Vec<u8>> {
        let mut retried = false;
        loop {
            match self.dns_exchange_once(query.clone()).await {
                Ok(response) => return Ok(response),
                Err(e) if !retried && is_tunnel_down_message(&e.to_string()) => {
                    retried = true;
                    debug!("DNS query hit a dead tunnel ({}); retrying once", e);
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn dns_exchange_once(&self, query: Vec<u8>) -> Result<Vec<u8>> {
        self.ensure_connected().await?;

        // 限制同时发往 Worker 的 DNS 查询数量：每个查询在 Worker 侧都是一个
        // DoH 子请求，并发过多会挤占 Connect 的额度、放大 Connect 超时。
        let _slot = self
            .dns_slots
            .acquire()
            .await
            .map_err(|_| AnyError::from("DNS slot closed"))?;

        let request_id = allocate_dns_request_id(&self.next_dns_id);
        let (tx, rx) = oneshot::channel();
        self.pending_dns.lock().unwrap().insert(request_id, tx);

        let send_result = self
            .get_sender()
            .send(ZksMessage::DnsQuery {
                request_id,
                query: Bytes::from(query),
            })
            .await;

        if let Err(e) = send_result {
            self.pending_dns.lock().unwrap().remove(&request_id);
            self.health.mark_dead();
            return Err(format!(
                "DNS query send failed ({}): {}",
                TUNNEL_DOWN_REASON_CLOSED, e
            )
            .into());
        }

        match timeout(DNS_TIMEOUT, rx).await {
            Ok(Ok(Ok(response))) => Ok(response.to_vec()),
            Ok(Ok(Err(e))) => Err(format!("DNS query failed: {}", e).into()),
            Ok(Err(_)) => {
                self.health.mark_dead();
                Err(format!("DNS query aborted ({})", TUNNEL_DOWN_REASON_CLOSED).into())
            }
            Err(_) => {
                self.pending_dns.lock().unwrap().remove(&request_id);
                self.mark_dead_if_stale();
                Err("DNS query timed out".into())
            }
        }
    }

    pub async fn active_stream_count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    pub async fn sender(&self) -> mpsc::Sender<ZksMessage> {
        self.get_sender()
    }

    fn cleanup_stream(&self, stream_id: StreamId) {
        self.streams.lock().unwrap().remove(&stream_id);
        self.pending_connections.lock().unwrap().remove(&stream_id);
    }

    pub fn get_next_stream_id(&self) -> StreamId {
        self.next_stream_id.fetch_add(1, Ordering::SeqCst)
    }

    pub fn register_http_request(&self, stream_id: StreamId) -> Result<mpsc::Receiver<ZksMessage>> {
        let (tx, rx) = mpsc::channel(1);
        self.pending_http_requests
            .lock()
            .unwrap()
            .insert(stream_id, tx);
        Ok(rx)
    }

    pub async fn send_message(&self, msg: ZksMessage) -> Result<()> {
        match self.get_sender().send(msg).await {
            Ok(()) => Ok(()),
            Err(e) => {
                // 通道关闭 = writer 已退出：标记断开，下次 ensure_connected 会重连
                self.health.mark_dead();
                Err(format!("Failed to send message: {}", e).into())
            }
        }
    }

    pub async fn send_data(&self, stream_id: StreamId, payload: Bytes) -> Result<()> {
        match self
            .get_data_sender()
            .send(ZksMessage::Data { stream_id, payload })
            .await
        {
            Ok(()) => Ok(()),
            Err(e) => {
                self.health.mark_dead();
                Err(format!("Failed to send data: {}", e).into())
            }
        }
    }

    pub async fn close_stream(&self, stream_id: StreamId) -> Result<()> {
        self.send_message(ZksMessage::Close { stream_id }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use std::collections::HashSet;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::WebSocketStream;

    use super::super::io::complete_pending_dns;
    use super::super::state::RECONNECT_MAX_DELAY;

    #[test]
    fn dns_request_ids_stay_within_u16_and_wrap() {
        let counter = AtomicU32::new(0xFFFF);
        let first = allocate_dns_request_id(&counter);
        let second = allocate_dns_request_id(&counter);
        assert_eq!(first, 0xFFFF);
        assert_eq!(second, 0, "counter must wrap to 0, never exceed u16");
    }

    #[test]
    fn concurrent_dns_ids_are_unique() {
        let counter = AtomicU32::new(1);
        let ids: Vec<u32> = (0..1000)
            .map(|_| allocate_dns_request_id(&counter))
            .collect();
        let unique: HashSet<u32> = ids.iter().copied().collect();
        assert_eq!(unique.len(), ids.len());
        assert!(ids.iter().all(|id| *id <= u16::MAX as u32));
    }

    #[tokio::test]
    async fn dns_responses_are_correlated_by_request_id() {
        // 模拟并发 100 条 DNS 查询：每条挂一个 oneshot，响应乱序回填，
        // 每个等待者必须收到自己的响应内容。
        let pending: PendingDnsMap = Arc::new(StdMutex::new(HashMap::new()));
        let mut receivers = Vec::new();
        for id in 0..100u32 {
            let (tx, rx) = oneshot::channel();
            pending.lock().unwrap().insert(id, tx);
            receivers.push((id, rx));
        }

        // 倒序回填，模拟乱序到达
        for (id, _) in receivers.iter().rev() {
            assert!(complete_pending_dns(
                &pending,
                *id,
                Ok(Bytes::from(format!("resp-{}", id)))
            ));
        }

        for (id, rx) in receivers {
            let got = rx.await.unwrap().unwrap();
            assert_eq!(got, Bytes::from(format!("resp-{}", id)));
        }
        assert!(pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_dns_response_is_dropped() {
        let pending: PendingDnsMap = Arc::new(StdMutex::new(HashMap::new()));
        assert!(!complete_pending_dns(&pending, 42, Ok(Bytes::new())));
    }

    #[tokio::test]
    async fn pending_dns_are_failed_on_tunnel_close() {
        let pending: PendingDnsMap = Arc::new(StdMutex::new(HashMap::new()));
        let (tx, rx) = oneshot::channel();
        pending.lock().unwrap().insert(7, tx);

        // 模拟 reader 退出时的清理
        for (_, tx) in pending.lock().unwrap().drain() {
            let _ = tx.send(Err("tunnel closed".to_string()));
        }

        let err = rx.await.unwrap().unwrap_err();
        assert_eq!(err, "tunnel closed");
    }

    #[test]
    fn connection_health_tracks_state() {
        let h = ConnectionHealth::new(true);
        assert!(h.is_connected());
        assert!(!h.is_stale(), "fresh connection is not stale");

        assert!(h.mark_dead(), "first mark_dead reports prior state");
        assert!(!h.is_connected());
        assert!(!h.mark_dead(), "second mark_dead is a no-op");

        h.mark_connected();
        assert!(h.is_connected());
        assert!(!h.is_stale());

        // 从未收到过帧 → 视为陈旧
        let h2 = ConnectionHealth::new(false);
        assert!(h2.is_stale());
    }

    #[test]
    fn reconnect_delay_grows_and_caps() {
        // 第 1 次失败约 500ms（±20%）
        let d1 = reconnect_delay(1);
        assert!(
            d1 >= Duration::from_millis(400) && d1 <= Duration::from_millis(600),
            "unexpected first backoff: {:?}",
            d1
        );

        // 前 6 次严格增长
        let mut prev = d1;
        for failures in 2..=6 {
            let d = reconnect_delay(failures);
            assert!(d > prev, "backoff must grow: {:?} -> {:?}", prev, d);
            prev = d;
        }

        // 之后封顶在 30s（允许抖动上限 36s）
        for failures in 7..=20 {
            let d = reconnect_delay(failures);
            assert!(
                d <= RECONNECT_MAX_DELAY.mul_f64(1.2),
                "backoff must be capped: {:?}",
                d
            );
        }
    }

    #[tokio::test]
    async fn ensure_connected_fails_fast_during_backoff() {
        // 断网且处于退避窗口时，请求必须立刻失败，不能每个请求都发起握手。
        let (sender_tx, _receiver) = mpsc::channel(1);
        let (data_tx, _data_rx) = mpsc::channel(1);
        let (streams, pending_conn, pending_http, pending_dns) = pending_maps();
        let health = ConnectionHealth::new(false);
        let mut state = ReconnectState::default();
        state.failures = 5;
        state.next_attempt_at = Some(Instant::now() + Duration::from_secs(30));

        let client = TunnelClient {
            sender: Arc::new(StdRwLock::new(sender_tx)),
            data_sender: Arc::new(StdRwLock::new(data_tx)),
            next_stream_id: Arc::new(AtomicU32::new(1)),
            next_dns_id: Arc::new(AtomicU32::new(1)),
            streams,
            pending_connections: pending_conn,
            pending_http_requests: pending_http,
            pending_dns,
            dns_slots: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_DNS)),
            auth_token: None,
            backup_addrs: vec![],
            url: "wss://unreachable.invalid/ws".to_string(),
            cf_ip: None,
            endpoint_ip: None,
            ech: None,
            io_handles: Arc::new(StdMutex::new((
                tokio::spawn(async {}).abort_handle(),
                tokio::spawn(async {}).abort_handle(),
            ))),
            health: health.clone(),
            reconnect: Arc::new(tokio::sync::Mutex::new(state)),
        };

        let started = Instant::now();
        let err = client.ensure_connected().await.unwrap_err().to_string();
        assert!(
            err.contains("next reconnect in"),
            "unexpected error: {}",
            err
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "must fail fast, took {:?}",
            started.elapsed()
        );
        assert!(!health.is_connected());
    }

    /// 建立一对内存 WebSocket（客户端 + 服务端），用于测试 IO 任务。
    async fn ws_pair() -> (
        WebSocketStream<tokio::io::DuplexStream>,
        WebSocketStream<tokio::io::DuplexStream>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (client, server) = tokio::join!(
            tokio_tungstenite::client_async("ws://test/", client_io),
            tokio_tungstenite::accept_async(server_io),
        );
        (client.unwrap().0, server.unwrap())
    }

    fn pending_maps() -> (StreamMap, PendingMap, HttpResponseMap, PendingDnsMap) {
        (
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(HashMap::new())),
            Arc::new(StdMutex::new(HashMap::new())),
        )
    }

    /// 构造一个"已连接"的假客户端：控制通道的接收端留给测试扮演 Worker，
    /// 这样可以直接测 `try_open_stream` 握手中的各种应答分支。
    fn fake_connected_client() -> (TunnelClient, mpsc::Receiver<ZksMessage>, PendingMap) {
        let (sender_tx, control_rx) = mpsc::channel(8);
        let (data_tx, _data_rx) = mpsc::channel(8);
        let (streams, pending_conn, pending_http, pending_dns) = pending_maps();
        let client = TunnelClient {
            sender: Arc::new(StdRwLock::new(sender_tx)),
            data_sender: Arc::new(StdRwLock::new(data_tx)),
            next_stream_id: Arc::new(AtomicU32::new(1)),
            next_dns_id: Arc::new(AtomicU32::new(1)),
            streams,
            pending_connections: pending_conn.clone(),
            pending_http_requests: pending_http,
            pending_dns,
            dns_slots: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_DNS)),
            auth_token: None,
            backup_addrs: vec![],
            url: "wss://unreachable.invalid/ws".to_string(),
            cf_ip: None,
            endpoint_ip: None,
            ech: None,
            io_handles: Arc::new(StdMutex::new((
                tokio::spawn(async {}).abort_handle(),
                tokio::spawn(async {}).abort_handle(),
            ))),
            health: ConnectionHealth::new(true),
            reconnect: Arc::new(tokio::sync::Mutex::new(ReconnectState::default())),
        };
        (client, control_rx, pending_conn)
    }

    #[test]
    fn tunnel_down_reasons_are_recognised() {
        assert!(is_tunnel_down_reason(TUNNEL_DOWN_REASON_CLOSED));
        assert!(is_tunnel_down_reason(TUNNEL_DOWN_REASON_RECONNECTING));
        // Worker 明确拒绝目标连接：隧道本身是好的，不能重试
        assert!(!is_tunnel_down_reason(
            "connection refused: example.com:443"
        ));

        assert!(is_tunnel_down_message("Connection failed: tunnel closed"));
        assert!(is_tunnel_down_message(
            "tunnel unavailable (next reconnect in 3.2s)"
        ));
        assert!(is_tunnel_down_message(
            "DNS query send failed (reconnecting)"
        ));
        assert!(!is_tunnel_down_message("DNS query timed out"));
        assert!(!is_tunnel_down_message("Connection failed: 1.1.1.1:443"));
    }

    #[tokio::test]
    async fn handshake_drop_is_classified_as_tunnel_down() {
        let (client, mut control_rx, pending) = fake_connected_client();

        let worker = tokio::spawn(async move {
            if let Some(ZksMessage::Connect { stream_id, .. }) = control_rx.recv().await {
                // 模拟 reader 退出时 fail_pending 的写法
                if let Some(tx) = pending.lock().unwrap().remove(&stream_id) {
                    let _ = tx.send(Err(TUNNEL_DOWN_REASON_CLOSED.to_string()));
                }
            }
        });

        let err = client
            .try_open_stream("example.com", 443, None, vec![])
            .await
            .unwrap_err();
        worker.await.unwrap();

        match err {
            StreamOpenError::TunnelDown(m) => assert_eq!(m, TUNNEL_DOWN_REASON_CLOSED),
            StreamOpenError::Fatal(m) => panic!("tunnel down must not be fatal: {}", m),
        }
    }

    #[tokio::test]
    async fn target_rejection_is_classified_as_fatal() {
        let (client, mut control_rx, pending) = fake_connected_client();

        let worker = tokio::spawn(async move {
            if let Some(ZksMessage::Connect { stream_id, .. }) = control_rx.recv().await {
                if let Some(tx) = pending.lock().unwrap().remove(&stream_id) {
                    let _ = tx.send(Err("connection refused".to_string()));
                }
            }
        });

        let err = client
            .try_open_stream("example.com", 443, None, vec![])
            .await
            .unwrap_err();
        worker.await.unwrap();

        match err {
            StreamOpenError::Fatal(m) => {
                assert!(m.contains("connection refused"), "unexpected: {}", m)
            }
            StreamOpenError::TunnelDown(m) => panic!("target rejection must not retry: {}", m),
        }
    }

    #[tokio::test]
    async fn reader_survives_ping_and_processes_binary() {
        let (client_ws, mut server_ws) = ws_pair().await;
        let (write, read) = client_ws.split();
        let (streams, pending_conn, pending_http, pending_dns) = pending_maps();
        let health = ConnectionHealth::new(true);

        let (dns_tx, dns_rx) = oneshot::channel();
        pending_dns.lock().unwrap().insert(7, dns_tx);

        let (sender_tx, control_rx) = mpsc::channel(8);
        let (_data_tx, data_rx) = mpsc::channel(8);
        let _handles = spawn_io_tasks(
            write,
            read,
            sender_tx.clone(),
            control_rx,
            data_rx,
            streams,
            pending_conn,
            pending_http,
            pending_dns,
            health.clone(),
        );

        // 旧实现会在收到 Ping 时直接退出 reader；修复后必须继续工作。
        server_ws
            .send(Message::Ping(Bytes::from_static(b"p")))
            .await
            .unwrap();
        let resp = ZksMessage::DnsResponse {
            request_id: 7,
            response: Bytes::from_static(b"answer"),
        };
        server_ws
            .send(Message::Binary(resp.encode().to_vec().into()))
            .await
            .unwrap();

        let got = timeout(Duration::from_secs(2), dns_rx)
            .await
            .expect("dns response timeout")
            .unwrap()
            .unwrap();
        assert_eq!(got, Bytes::from_static(b"answer"));
        assert!(health.is_connected(), "Ping must not kill the reader");

        // 关闭写端：writer 退出 → 标记断开 → reader 收尾
        drop(sender_tx);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !health.is_connected(),
            "writer exit must mark the connection disconnected"
        );
    }

    #[tokio::test]
    async fn close_frame_marks_disconnected_and_fails_pending() {
        let (client_ws, mut server_ws) = ws_pair().await;
        let (write, read) = client_ws.split();
        let (streams, pending_conn, pending_http, pending_dns) = pending_maps();
        let health = ConnectionHealth::new(true);

        let (conn_tx, conn_rx) = oneshot::channel();
        pending_conn.lock().unwrap().insert(1, conn_tx);
        let (dns_tx, dns_rx) = oneshot::channel();
        pending_dns.lock().unwrap().insert(2, dns_tx);

        let (sender_tx, control_rx) = mpsc::channel(8);
        let (_data_tx, data_rx) = mpsc::channel(8);
        let _handles = spawn_io_tasks(
            write,
            read,
            sender_tx.clone(),
            control_rx,
            data_rx,
            streams,
            pending_conn,
            pending_http,
            pending_dns,
            health.clone(),
        );

        server_ws.close(None).await.unwrap();

        // 挂起请求必须立刻失败，而不是等到 10s 超时
        let dns_err = timeout(Duration::from_secs(2), dns_rx)
            .await
            .expect("pending DNS should be failed")
            .unwrap()
            .unwrap_err();
        assert_eq!(dns_err, "tunnel closed");
        let conn_err = timeout(Duration::from_secs(2), conn_rx)
            .await
            .expect("pending connect should be failed")
            .unwrap()
            .unwrap_err();
        assert_eq!(conn_err, "tunnel closed");

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!health.is_connected());
        drop(sender_tx);
    }
}
