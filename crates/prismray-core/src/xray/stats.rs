// SPDX-License-Identifier: MPL-2.0

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Version};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficSnapshot {
    pub downlink_bytes: i64,
    pub uplink_bytes: i64,
    pub download_speed: f64,
    pub upload_speed: f64,
    pub timestamp: i64,
}

/// Encodes `xray.app.stats.command.QueryStatsRequest { pattern: string (field 1), reset: bool (field 2) }`.
pub fn encode_query_stats_request(pattern: &str, reset: bool) -> Vec<u8> {
    let mut proto = Vec::with_capacity(pattern.len() + 6);
    if !pattern.is_empty() {
        proto.push((1 << 3) | 2); // field 1, length-delimited
        encode_varint(pattern.len() as u64, &mut proto);
        proto.extend_from_slice(pattern.as_bytes());
    }
    if reset {
        proto.push(2 << 3); // field 2, varint
        proto.push(1);
    }
    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0); // uncompressed gRPC frame
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(&proto);
    frame
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(buf: &[u8], off: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *off < buf.len() && shift < 64 {
        let b = buf[*off];
        *off += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Decodes `xray.app.stats.command.QueryStatsResponse { repeated Stat stat = 1; }`
/// where `Stat { string name = 1; int64 value = 2; }`.
pub fn decode_query_stats_response(grpc_body: &[u8]) -> Result<Vec<(String, i64)>, String> {
    if grpc_body.len() < 5 {
        return Ok(Vec::new());
    }
    if grpc_body[0] != 0 {
        return Err("compressed gRPC response unsupported".into());
    }
    let msg_len =
        u32::from_be_bytes([grpc_body[1], grpc_body[2], grpc_body[3], grpc_body[4]]) as usize;
    if grpc_body.len() < 5 + msg_len {
        return Err("truncated gRPC frame".into());
    }
    let data = &grpc_body[5..5 + msg_len];
    let mut off = 0;
    let mut stats = Vec::new();
    while off < data.len() {
        let Some(tag) = decode_varint(data, &mut off) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                let Some(len) = decode_varint(data, &mut off) else {
                    break;
                };
                let end = off.saturating_add(len as usize);
                if end > data.len() {
                    break;
                }
                if let Some((name, val)) = decode_stat_entry(&data[off..end]) {
                    stats.push((name, val));
                }
                off = end;
            }
            (_, 0) => {
                let _ = decode_varint(data, &mut off);
            }
            (_, 1) => off = off.saturating_add(8),
            (_, 2) => {
                let Some(len) = decode_varint(data, &mut off) else {
                    break;
                };
                off = off.saturating_add(len as usize);
            }
            (_, 5) => off = off.saturating_add(4),
            _ => break,
        }
    }
    Ok(stats)
}

fn decode_stat_entry(buf: &[u8]) -> Option<(String, i64)> {
    let mut off = 0;
    let mut name = String::new();
    let mut value = 0i64;
    while off < buf.len() {
        let tag = decode_varint(buf, &mut off)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                let len = decode_varint(buf, &mut off)? as usize;
                let end = off.saturating_add(len);
                if end > buf.len() {
                    return None;
                }
                name = String::from_utf8_lossy(&buf[off..end]).into_owned();
                off = end;
            }
            (2, 0) => {
                value = decode_varint(buf, &mut off)? as i64;
            }
            (_, 0) => {
                let _ = decode_varint(buf, &mut off)?;
            }
            (_, 1) => off = off.saturating_add(8),
            (_, 2) => {
                let len = decode_varint(buf, &mut off)? as usize;
                off = off.saturating_add(len);
            }
            (_, 5) => off = off.saturating_add(4),
            _ => return None,
        }
    }
    Some((name, value))
}

const MAX_XRAY_STATS_BODY: usize = 8 << 20;

async fn send_query_stats_on_h2(
    send_req: &mut h2::client::SendRequest<Bytes>,
    api_addr: &str,
    pattern: &str,
    reset: bool,
) -> Result<Vec<(String, i64)>, String> {
    let req = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri(format!(
            "http://{api_addr}/xray.app.stats.command.StatsService/QueryStats"
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|e| format!("xray stats req build: {e}"))?;

    let (resp_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| format!("xray stats send_request: {e}"))?;
    let payload = encode_query_stats_request(pattern, reset);
    send_stream
        .send_data(Bytes::from(payload), true)
        .map_err(|e| format!("xray stats send_data: {e}"))?;

    let resp = resp_fut
        .await
        .map_err(|e| format!("xray stats response: {e}"))?;
    let mut body = resp.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("xray stats body read: {e}"))?;
        if raw.len().saturating_add(chunk.len()) > MAX_XRAY_STATS_BODY {
            return Err("xray stats response exceeds 8 MiB".into());
        }
        raw.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    decode_query_stats_response(&raw)
}

/// Calls `xray.app.stats.command.StatsService/QueryStats` directly over cleartext HTTP/2 (h2c),
/// avoiding spawning the `xray` binary every second.
pub async fn query_stats_grpc(
    api_addr: &str,
    pattern: &str,
    reset: bool,
    timeout: Duration,
) -> Result<Vec<(String, i64)>, String> {
    tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect(api_addr)
            .await
            .map_err(|e| format!("xray stats connect {api_addr}: {e}"))?;
        let (mut send_req, conn) = h2::client::handshake(tcp)
            .await
            .map_err(|e| format!("xray stats h2 handshake: {e}"))?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let res = send_query_stats_on_h2(&mut send_req, api_addr, pattern, reset).await;
        drop(send_req);
        conn_task.abort();
        res
    })
    .await
    .map_err(|_| "xray stats query timed out".to_string())?
}

pub fn aggregate_outbound_stats(entries: &[(String, i64)], now_ms: i64) -> TrafficSnapshot {
    let mut snap = TrafficSnapshot {
        timestamp: now_ms,
        ..Default::default()
    };
    for (name, val) in entries {
        if !name.starts_with("outbound>>>") {
            continue;
        }
        if name.ends_with(">>>traffic>>>downlink") {
            snap.downlink_bytes += *val;
        } else if name.ends_with(">>>traffic>>>uplink") {
            snap.uplink_bytes += *val;
        }
    }
    snap
}

pub struct StatsClient {
    api_addr: String,
    interval: Duration,
    latest: Arc<Mutex<Option<TrafficSnapshot>>>,
    tx: broadcast::Sender<TrafficSnapshot>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl StatsClient {
    pub fn new(api_addr: &str) -> Self {
        let (tx, _) = broadcast::channel(32);
        Self {
            api_addr: api_addr.to_string(),
            interval: Duration::from_secs(1),
            latest: Arc::new(Mutex::new(None)),
            tx,
            task: Mutex::new(None),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TrafficSnapshot> {
        self.tx.subscribe()
    }

    pub fn latest(&self) -> Option<TrafficSnapshot> {
        self.latest.lock().unwrap().clone()
    }

    pub fn start(&self) {
        let mut guard = self.task.lock().unwrap();
        if guard.is_some() {
            return;
        }
        let addr = self.api_addr.clone();
        let interval = self.interval;
        let latest = Arc::clone(&self.latest);
        let tx = self.tx.clone();
        *guard = Some(tokio::spawn(async move {
            struct AbortOnDrop(JoinHandle<()>);
            impl Drop for AbortOnDrop {
                fn drop(&mut self) {
                    self.0.abort();
                }
            }
            let mut ticker = tokio::time::interval(interval);
            let mut last = Instant::now();
            let mut persistent: Option<(h2::client::SendRequest<Bytes>, AbortOnDrop)> = None;
            loop {
                ticker.tick().await;
                let now_ms = chrono::Utc::now().timestamp_millis();
                let entries = tokio::time::timeout(Duration::from_secs(3), async {
                    if persistent.is_none() {
                        let tcp = TcpStream::connect(&addr).await.ok()?;
                        let (send_req, conn) = h2::client::handshake(tcp).await.ok()?;
                        let conn_task = AbortOnDrop(tokio::spawn(async move {
                            let _ = conn.await;
                        }));
                        persistent = Some((send_req, conn_task));
                    }
                    let (send_req, conn_task) = persistent.take()?;
                    let mut send_req = send_req.ready().await.ok()?;
                    match send_query_stats_on_h2(&mut send_req, &addr, "", true).await {
                        Ok(v) => {
                            persistent = Some((send_req, conn_task));
                            Some(v)
                        }
                        Err(_) => None,
                    }
                })
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
                let mut snap = aggregate_outbound_stats(&entries, now_ms);
                let now = Instant::now();
                let elapsed = now.duration_since(last).as_secs_f64().max(0.001);
                last = now;
                snap.download_speed = (snap.downlink_bytes as f64) / 1024.0 / 1024.0 / elapsed;
                snap.upload_speed = (snap.uplink_bytes as f64) / 1024.0 / 1024.0 / elapsed;
                *latest.lock().unwrap() = Some(snap.clone());
                let _ = tx.send(snap);
            }
        }));
    }

    pub fn stop(&self) {
        if let Some(handle) = self.task.lock().unwrap().take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_query_stats_codec_roundtrip() {
        let req = encode_query_stats_request("outbound>>>", true);
        assert_eq!(req[0], 0);
        assert!(req.len() > 5);

        // Manually build a QueryStatsResponse with 2 Stat messages
        let build_stat = |name: &str, value: u64| -> Vec<u8> {
            let mut s = Vec::new();
            s.push((1 << 3) | 2);
            encode_varint(name.len() as u64, &mut s);
            s.extend_from_slice(name.as_bytes());
            s.push(2 << 3);
            encode_varint(value, &mut s);
            s
        };
        let s1 = build_stat("outbound>>>proxy>>>traffic>>>downlink", 2048);
        let s2 = build_stat("outbound>>>proxy>>>traffic>>>uplink", 512);
        let mut msg = Vec::new();
        for s in [&s1, &s2] {
            msg.push((1 << 3) | 2);
            encode_varint(s.len() as u64, &mut msg);
            msg.extend_from_slice(s);
        }
        let mut frame = vec![0u8];
        frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        frame.extend_from_slice(&msg);

        let decoded = decode_query_stats_response(&frame).unwrap();
        assert_eq!(decoded.len(), 2);
        let snap = aggregate_outbound_stats(&decoded, 123456);
        assert_eq!(snap.downlink_bytes, 2048);
        assert_eq!(snap.uplink_bytes, 512);
    }
}
