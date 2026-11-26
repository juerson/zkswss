//! 隧道帧读写任务（I/O 层）。
//!
//! `spawn_io_tasks` 把一条已建好的 WebSocket 拆成 reader / writer 两个任务：
//! - writer：心跳 + 控制帧 + 数据帧（两条 mpsc 通道，避免大流量挤掉 DNS/Connect）；
//! - reader：解码 `ZksMessage` 并分发到流 / 挂起请求 / DNS 回调。
//!
//! 这一层的核心不变量：**连接存活由这里决定**（`ConnectionHealth`），
//! 任一方向退出都要立即失败所有挂起请求，不能让调用方干等超时。

use std::sync::{Arc, Mutex as StdMutex};

use bytes::Bytes;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, error, info, warn};
use zks_proto::ZksMessage;

use super::state::{
    ConnectionHealth, HttpResponseMap, PendingDnsMap, PendingMap, Result, StreamMap,
    HEARTBEAT_INTERVAL, TUNNEL_DOWN_REASON_CLOSED,
};

pub fn spawn_io_tasks<W, R>(
    mut write: W,
    mut read: R,
    control_tx: mpsc::Sender<ZksMessage>,
    mut control_rx: mpsc::Receiver<ZksMessage>,
    mut data_rx: mpsc::Receiver<ZksMessage>,
    streams: StreamMap,
    pending_connections: PendingMap,
    pending_http: HttpResponseMap,
    pending_dns: PendingDnsMap,
    health: Arc<ConnectionHealth>,
) -> (tokio::task::AbortHandle, tokio::task::AbortHandle)
where
    W: Sink<Message> + Unpin + Send + 'static,
    W::Error: std::fmt::Display,
    R: Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + Unpin
        + Send
        + 'static,
{
    // 任一方向退出 → 通知另一方收尾。watch 用于让被阻塞在 recv()/next() 的
    // 任务立刻醒来，而不是继续等一个已经死掉的 socket。
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let writer_abort: Arc<StdMutex<Option<tokio::task::AbortHandle>>> =
        Arc::new(StdMutex::new(None));

    let writer = {
        let health = health.clone();
        let mut shutdown = shutdown_rx.clone();
        let shutdown_tx = shutdown_tx.clone();
        tokio::spawn(async move {
            // 第一次 tick 从 HEARTBEAT_INTERVAL 之后开始；否则 interval 会立即触发
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
                HEARTBEAT_INTERVAL,
            );
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = ticker.tick() => {
                        // WS 层 Ping：维持 NAT/CF 映射；Pong 由 reader 接收。
                        // 长时间完全静默是连接被中间设备静默回收的主因。
                        if let Err(e) = write.send(Message::Ping(Bytes::from_static(b"zks"))).await {
                            warn!("WebSocket keepalive failed: {}", e);
                            break;
                        }
                    }
                    msg = control_rx.recv() => {
                        match msg {
                            Some(msg) => {
                                let encoded = msg.encode().to_vec();
                                if let Err(e) = write.send(Message::Binary(encoded.into())).await {
                                    error!("WebSocket write error: {}", e);
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    msg = data_rx.recv() => {
                        match msg {
                            Some(msg) => {
                                let encoded = msg.encode().to_vec();
                                if let Err(e) = write.send(Message::Binary(encoded.into())).await {
                                    error!("WebSocket write error: {}", e);
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            // writer 退出：socket 已不可写，标记断开并唤醒 reader 做清理。
            health.mark_dead();
            debug!("Writer task exiting");
            let _ = shutdown_tx.send(true);
        })
    };
    *writer_abort.lock().unwrap() = Some(writer.abort_handle());

    let reader = {
        let health = health.clone();
        let mut shutdown = shutdown_rx;
        let shutdown_tx = shutdown_tx;
        let writer_abort = writer_abort.clone();
        // 只持 WeakSender：reader 若持强引用，`control_rx` 永远不会关闭，
        // 客户端整体 drop 后 writer 也退不出去（socket 泄漏）。
        let control_tx = control_tx.downgrade();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    frame = read.next() => {
                        match frame {
                            Some(Ok(frame)) => {
                                // 任何帧（含 Ping/Pong/Text）都说明链路活着
                                health.touch();
                                match frame {
                                    Message::Binary(data) => {
                                        let Ok(tunnel_msg) = ZksMessage::decode(&data) else {
                                            continue;
                                        };
                                        match tunnel_msg {
                                            ZksMessage::Data { stream_id, payload } => {
                                                let tx = streams
                                                    .lock()
                                                    .unwrap()
                                                    .get(&stream_id)
                                                    .map(|s| s.tx.clone());
                                                if let Some(tx) = tx {
                                                    // 关键：reader 是整条隧道共享的，这里绝不能
                                                    // `send().await`——哪怕带超时，阻塞投递也等于
                                                    // 一条流的本地消费者卡住时冻结**所有**流的收包
                                                    // （表现为"隧道没断但网页全打不开"）。
                                                    // try_send 非阻塞：缓冲满（约 4MB 未消费）时
                                                    // 只牺牲这一条流，其他流继续收包。
                                                    match tx.try_send(payload) {
                                                        Ok(()) => {}
                                                        Err(mpsc::error::TrySendError::Full(_)) => {
                                                            warn!(
                                                                "Stream {} consumer stalled (buffer full); closing stream",
                                                                stream_id
                                                            );
                                                            streams.lock().unwrap().remove(&stream_id);
                                                            if let Some(ctrl) = control_tx.upgrade() {
                                                                let _ = ctrl.try_send(
                                                                    ZksMessage::Close { stream_id },
                                                                );
                                                            }
                                                        }
                                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                                            debug!(
                                                                "Stream {} receiver dropped",
                                                                stream_id
                                                            );
                                                            streams.lock().unwrap().remove(&stream_id);
                                                        }
                                                    }
                                                }
                                            }
                                            ZksMessage::Close { stream_id } => {
                                                streams.lock().unwrap().remove(&stream_id);
                                                debug!("Stream {} closed by server", stream_id);
                                            }
                                            ZksMessage::ErrorReply {
                                                stream_id,
                                                code,
                                                message,
                                            } => {
                                                error!("Stream {} error: {} (code {})", stream_id, message, code);
                                                if let Some(tx) = pending_connections.lock().unwrap().remove(&stream_id) {
                                                    let _ = tx.send(Err(message));
                                                }
                                                streams.lock().unwrap().remove(&stream_id);
                                            }
                                            ZksMessage::ConnectSuccess { stream_id } => {
                                                debug!("Stream {} connected successfully", stream_id);
                                                if let Some(tx) = pending_connections.lock().unwrap().remove(&stream_id) {
                                                    let _ = tx.send(Ok(()));
                                                }
                                            }
                                            ZksMessage::HttpResponse {
                                                stream_id, status, ..
                                            } => {
                                                debug!("HTTP response for stream {}: {}", stream_id, status);
                                                if let Some(tx) = pending_http.lock().unwrap().remove(&stream_id) {
                                                    let _ = tx.send(tunnel_msg);
                                                }
                                            }
                                            ZksMessage::DnsResponse {
                                                request_id,
                                                response,
                                            } => {
                                                debug!("DNS response for request {}", request_id);
                                                complete_pending_dns(&pending_dns, request_id, Ok(response));
                                            }
                                            _ => {}
                                        }
                                    }
                                    Message::Close(reason) => {
                                        info!("WebSocket closed by peer: {:?}", reason);
                                        break;
                                    }
                                    // Ping/Pong/Text/Frame：仅作为保活信号，不终止读取。
                                    // 旧实现用 `while let Some(Ok(Message::Binary))`，
                                    // 收到 Ping/Pong/Close 就会直接退出 reader，导致
                                    // sender 仍开着、客户端以为还连着、永不重连。
                                    _ => {}
                                }
                            }
                            Some(Err(e)) => {
                                warn!("WebSocket read error: {}", e);
                                break;
                            }
                            None => {
                                info!("WebSocket stream ended (peer closed)");
                                break;
                            }
                        }
                    }
                }
            }
            // 连接已死：立即失败所有挂起请求 / 关闭所有流，避免调用方干等超时。
            health.mark_dead();
            for (_, tx) in pending_connections.lock().unwrap().drain() {
                let _ = tx.send(Err(TUNNEL_DOWN_REASON_CLOSED.to_string()));
            }
            for (_, tx) in pending_dns.lock().unwrap().drain() {
                let _ = tx.send(Err(TUNNEL_DOWN_REASON_CLOSED.to_string()));
            }
            pending_http.lock().unwrap().clear();
            streams.lock().unwrap().clear();
            info!("WebSocket reader task closed/exited");
            let _ = shutdown_tx.send(true);
            // writer 可能卡在 write.send()，直接 abort（writer 无需要运行的清理）
            if let Some(h) = writer_abort.lock().unwrap().as_ref() {
                h.abort();
            }
        })
    };

    (writer.abort_handle(), reader.abort_handle())
}

/// 完成一个挂起的 DNS 请求；返回是否有等待者。
pub fn complete_pending_dns(
    pending_dns: &PendingDnsMap,
    request_id: u32,
    result: Result<Bytes, String>,
) -> bool {
    match pending_dns.lock().unwrap().remove(&request_id) {
        Some(tx) => {
            let _ = tx.send(result);
            true
        }
        None => false,
    }
}
