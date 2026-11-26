//! 隧道共享状态与小工具。
//!
//! 这里集中放：队列/映射类型、连接健康状态、重连退避、以及所有可调常量。
//! 连接建立（TLS/WS）在 `transport.rs`，帧读写任务在 `io.rs`，
//! 对外的 `TunnelClient` API 在 `client.rs`——三层互不掺杂。

use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex as StdMutex,
};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};
use zks_proto::{StreamId, ZksMessage};

// -----------------------------------------------------------------------------
// 通用错误类型
// -----------------------------------------------------------------------------
pub type AnyError = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T, E = AnyError> = std::result::Result<T, E>;

// -----------------------------------------------------------------------------
// 可调常量
// -----------------------------------------------------------------------------
/// WebSocket 保活心跳间隔。小于常见 NAT/CF 空闲回收阈值（通常 1~5 分钟），
/// 避免"长时间无数据 → 连接被静默丢弃 → 客户端不知道"。
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
/// 判定连接"陈旧"的阈值：超过这么久没收到任何帧，就认为可能是半开连接。
/// 心跳每 25s 一次（正常会收到 Pong），因此 35s 足够区分"空闲但健康"与"静默死亡"，
/// 又不会因为一次慢请求就误判。
pub const STALE_AFTER: Duration = Duration::from_secs(35);
/// 单次 Connect（Worker 建到目标的 TCP）超时。
///
/// 不是单纯的本地 RTT：它包含「帧到 Worker + Worker 连目标 + 回帧」，
/// 弱网/高峰时要过三程（客户端→CF→DO→目标），15s 容易把正常但慢的
/// 目标误判成失败，放宽到 20s。
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// 单条 DNS 查询超时。DNS 是页面加载第一跳，宁可快速失败让上层重试，
/// 也不要让一个查询把整页拖住 15s。
pub const DNS_TIMEOUT: Duration = Duration::from_secs(8);
/// 若下一个重试点在这么久之内，请求可以等它；否则立刻失败，避免堆积。
///
/// 弱网下重连往往就是差 1~2 秒：窗口太小会表现为「一抖就报错」。
pub const RECONNECT_WAIT_BUDGET: Duration = Duration::from_secs(5);
/// 重连退避起点；之后按指数增长（见 `reconnect_delay`）。
pub const RECONNECT_BASE_DELAY: Duration = Duration::from_millis(500);
/// 重连退避上限：断网时也至少每 15s 尝试一次。
/// 上限太长会让高峰抖动后"打不开网页"持续很久；看门狗会主动重连，
/// 15s 足够克制，又能更快恢复。
pub const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(15);
/// 单次重连（TCP+TLS+WS 握手）的超时，防止卡在黑洞地址上无限等。
pub const RECONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// 连接存活超过这么久才算"真的恢复"；否则视为抖动，继续退避。
pub const RECONNECT_STABLE_AFTER: Duration = Duration::from_secs(10);
/// 同时发往 Worker 的 DNS 查询上限（Worker 每个查询占一个 DoH 子请求）。
///
/// 页面往往一次并发解析十几个域名；4 太小会把它们排成队，首屏明显变慢。
/// 12 仍在 Cloudflare 单请求子请求额度内，且每个查询都很小。
pub const MAX_INFLIGHT_DNS: usize = 12;
/// 后台看门狗轮询间隔：连上/断开状态变化最多 2s 内被发现。
pub const SUPERVISOR_INTERVAL: Duration = Duration::from_secs(2);

/// `pending_connections` 里表示"隧道本身没了"的原因串（由 reader 退出 /
/// `try_reconnect` 的 `fail_pending` 写入）。这类失败换新流重试是安全的：
/// 此时 `ConnectSuccess` 还没到，客户端一个字节的目标数据都还没发出去。
pub const TUNNEL_DOWN_REASON_CLOSED: &str = "tunnel closed";
pub const TUNNEL_DOWN_REASON_RECONNECTING: &str = "reconnecting";

// -----------------------------------------------------------------------------
// 共享映射类型
// -----------------------------------------------------------------------------
pub type StreamMap = Arc<StdMutex<HashMap<StreamId, StreamState>>>;
pub type PendingMap = Arc<StdMutex<HashMap<StreamId, oneshot::Sender<Result<(), String>>>>>;
pub type HttpResponseMap = Arc<StdMutex<HashMap<StreamId, mpsc::Sender<ZksMessage>>>>;
pub type PendingDnsMap = Arc<StdMutex<HashMap<u32, oneshot::Sender<Result<Bytes, String>>>>>;

/// 一条本地流在隧道侧的状态：把 Worker 回来的数据交给本地消费者。
pub struct StreamState {
    pub tx: mpsc::Sender<Bytes>,
}

// -----------------------------------------------------------------------------
// 连接健康状态
// -----------------------------------------------------------------------------

/// 连接健康状态（与 IO 任务共享）。
///
/// 这是修复"WS 已死但客户端以为还连着"的关键：连接是否存活由 **reader/writer
/// 任务**决定，而不是由 mpsc `Sender::is_closed()` 决定。后者在"reader 已退出但
/// writer 还活着"时会一直返回 false，导致永不重连。
#[derive(Debug)]
pub struct ConnectionHealth {
    connected: AtomicBool,
    last_rx: StdMutex<Option<Instant>>,
}

impl ConnectionHealth {
    pub fn new(connected: bool) -> Arc<Self> {
        Arc::new(Self {
            connected: AtomicBool::new(connected),
            // 刚建立连接时以"现在"为基准，避免把新连接误判成陈旧
            last_rx: StdMutex::new(connected.then(Instant::now)),
        })
    }

    pub fn mark_connected(&self) {
        *self.last_rx.lock().unwrap() = Some(Instant::now());
        self.connected.store(true, Ordering::SeqCst);
    }

    /// 标记断开；返回之前是否处于连接状态（用于避免重复日志）。
    pub fn mark_dead(&self) -> bool {
        self.connected.swap(false, Ordering::SeqCst)
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn touch(&self) {
        *self.last_rx.lock().unwrap() = Some(Instant::now());
    }

    /// 最近一次收到帧是否已超过阈值（半开连接的判断依据）。
    pub fn is_stale(&self) -> bool {
        match *self.last_rx.lock().unwrap() {
            Some(t) => t.elapsed() >= STALE_AFTER,
            None => true,
        }
    }

    /// 距最近一次收到帧的时长（诊断用）。
    pub fn last_rx_age(&self) -> Option<Duration> {
        self.last_rx.lock().unwrap().map(|t| t.elapsed())
    }
}

// -----------------------------------------------------------------------------
// 重连节流
// -----------------------------------------------------------------------------

/// 全局重连节流状态（所有请求共享）。
///
/// 修复"断网时每个请求都各自重连"造成的重连风暴：旧实现在
/// `open_stream_with_options` 外层再套 `with_retry(3)`，而
/// `ensure_connected` 内部又有 3 次重试 —— 一个请求最多 9 次握手，
/// 几十个并发请求就是几百次握手，Cloudflare 侧会限流/拒绝，
/// 表现就是日志里成片的 "Attempt 2 failed (transient)"。
#[derive(Debug, Default)]
pub struct ReconnectState {
    /// 连续失败次数（成功后清零）。
    pub failures: u32,
    /// 下一次允许发起重连的时间点（退避窗口）。
    pub next_attempt_at: Option<Instant>,
    /// 上一次握手成功的时间，用于识别"连上就掉"的抖动。
    pub last_success_at: Option<Instant>,
}

/// 重连退避：500ms 起，指数增长，上限 30s，带 ±20% 抖动。
pub fn reconnect_delay(failures: u32) -> Duration {
    let exp = failures.saturating_sub(1).min(5);
    let base = RECONNECT_BASE_DELAY
        .saturating_mul(1u32 << exp)
        .min(RECONNECT_MAX_DELAY);
    // 0.8 ~ 1.2 的抖动，避免多个请求/客户端同时重连
    let jitter = 0.8 + (pseudo_random_fraction() * 0.4);
    base.mul_f64(jitter)
}

fn pseudo_random_fraction() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    f64::from(nanos % 1000) / 1000.0
}

// -----------------------------------------------------------------------------
// 错误分类
// -----------------------------------------------------------------------------

pub fn is_tunnel_down_reason(reason: &str) -> bool {
    reason == TUNNEL_DOWN_REASON_CLOSED || reason == TUNNEL_DOWN_REASON_RECONNECTING
}

/// 错误文本里是否包含"隧道已断"的特征（供 DNS 等字符串错误的路径复用）。
pub fn is_tunnel_down_message(msg: &str) -> bool {
    msg.contains(TUNNEL_DOWN_REASON_CLOSED)
        || msg.contains("tunnel unavailable")
        || msg.contains(TUNNEL_DOWN_REASON_RECONNECTING)
}
