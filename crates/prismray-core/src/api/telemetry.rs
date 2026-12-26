// SPDX-License-Identifier: MPL-2.0

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, watch};

use crate::singbox::clashapi::ConnectionsSnapshot;
use crate::storage::{Store, TrafficBucket};

use super::{ApiError, ApiServer};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TrafficRates {
    pub up: i64,
    pub down: i64,
    pub proxy_up: i64,
    pub proxy_down: i64,
    pub direct_up: i64,
    pub direct_down: i64,
    pub active_connections: usize,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficSplitDeltas {
    pub proxy_up: i64,
    pub proxy_down: i64,
    pub direct_up: i64,
    pub direct_down: i64,
}

#[derive(Debug, Clone, Copy)]
struct ConnByteCounter {
    up: i64,
    down: i64,
    gen: u64,
}

pub struct TrafficSplitTracker {
    initialized: bool,
    last_at: Option<Instant>,
    last_total_up: i64,
    last_total_down: i64,
    conns: HashMap<String, ConnByteCounter>,
    conn_gen: u64,
    max_gap: Duration,
}

impl TrafficSplitTracker {
    pub fn new(max_gap: Duration) -> Self {
        Self {
            initialized: false,
            last_at: None,
            last_total_up: 0,
            last_total_down: 0,
            conns: HashMap::new(),
            conn_gen: 0,
            max_gap: if max_gap.is_zero() {
                Duration::from_secs(15)
            } else {
                max_gap
            },
        }
    }

    pub fn reset(&mut self) {
        self.initialized = false;
        self.last_at = None;
        self.last_total_up = 0;
        self.last_total_down = 0;
        self.conns.clear();
        self.conn_gen = 0;
    }

    pub fn update(
        &mut self,
        snap: &ConnectionsSnapshot,
        now: Instant,
        default_direct: bool,
    ) -> TrafficRates {
        self.update_with_deltas(snap, now, default_direct).0
    }

    pub fn update_with_deltas(
        &mut self,
        snap: &ConnectionsSnapshot,
        now: Instant,
        default_direct: bool,
    ) -> (TrafficRates, TrafficSplitDeltas) {
        let mut out = TrafficRates {
            active_connections: snap.connections.len(),
            timestamp: Utc::now().timestamp_millis(),
            ..Default::default()
        };
        let stale_or_reset = !self.initialized
            || self
                .last_at
                .map(|t| now.saturating_duration_since(t) > self.max_gap)
                .unwrap_or(true)
            || snap.upload_total < self.last_total_up
            || snap.download_total < self.last_total_down;

        if stale_or_reset {
            self.conns.clear();
            self.conn_gen = self.conn_gen.wrapping_add(1);
            let gen = self.conn_gen;
            for c in &snap.connections {
                if c.id.is_empty() {
                    continue;
                }
                self.conns.insert(
                    c.id.clone(),
                    ConnByteCounter {
                        up: c.upload.max(0),
                        down: c.download.max(0),
                        gen,
                    },
                );
            }
            self.last_total_up = snap.upload_total.max(0);
            self.last_total_down = snap.download_total.max(0);
            self.last_at = Some(now);
            self.initialized = true;
            return (out, TrafficSplitDeltas::default());
        }

        let mut elapsed = self
            .last_at
            .map(|t| now.saturating_duration_since(t).as_secs_f64())
            .unwrap_or(1.0);
        if elapsed < 0.25 {
            elapsed = 1.0;
        }

        let total_up_delta = (snap.upload_total - self.last_total_up).max(0);
        let total_down_delta = (snap.download_total - self.last_total_down).max(0);

        let mut direct_up_delta: i64 = 0;
        let mut direct_down_delta: i64 = 0;
        let mut proxy_up_delta: i64 = 0;
        let mut proxy_down_delta: i64 = 0;
        self.conn_gen = self.conn_gen.wrapping_add(1);
        let gen = self.conn_gen;

        for c in &snap.connections {
            if c.id.is_empty() {
                continue;
            }
            let cur_up = c.upload.max(0);
            let cur_down = c.download.max(0);
            let direct = is_direct_chain(&c.chains);
            let (du, dd) = if let Some(prev) = self.conns.get_mut(&c.id) {
                let deltas = ((cur_up - prev.up).max(0), (cur_down - prev.down).max(0));
                prev.up = cur_up;
                prev.down = cur_down;
                prev.gen = gen;
                deltas
            } else {
                self.conns.insert(
                    c.id.clone(),
                    ConnByteCounter {
                        up: cur_up,
                        down: cur_down,
                        gen,
                    },
                );
                (cur_up, cur_down)
            };
            if direct {
                direct_up_delta += du;
                direct_down_delta += dd;
            } else {
                proxy_up_delta += du;
                proxy_down_delta += dd;
            }
        }
        self.conns.retain(|_, v| v.gen == gen);
        if self.conns.capacity() > 256 && self.conns.capacity() > self.conns.len().saturating_mul(4)
        {
            self.conns
                .shrink_to(self.conns.len().saturating_mul(2).max(64));
        }

        (direct_up_delta, proxy_up_delta) = reconcile_split_delta(
            total_up_delta,
            direct_up_delta,
            proxy_up_delta,
            default_direct,
        );
        (direct_down_delta, proxy_down_delta) = reconcile_split_delta(
            total_down_delta,
            direct_down_delta,
            proxy_down_delta,
            default_direct,
        );

        let deltas = TrafficSplitDeltas {
            proxy_up: proxy_up_delta,
            proxy_down: proxy_down_delta,
            direct_up: direct_up_delta,
            direct_down: direct_down_delta,
        };

        out.proxy_up = (proxy_up_delta as f64 / elapsed).round() as i64;
        out.proxy_down = (proxy_down_delta as f64 / elapsed).round() as i64;
        out.direct_up = (direct_up_delta as f64 / elapsed).round() as i64;
        out.direct_down = (direct_down_delta as f64 / elapsed).round() as i64;
        out.up = out.proxy_up + out.direct_up;
        out.down = out.proxy_down + out.direct_down;

        self.last_total_up = snap.upload_total.max(0);
        self.last_total_down = snap.download_total.max(0);
        self.last_at = Some(now);
        (out, deltas)
    }
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

pub fn is_direct_chain(chains: &[String]) -> bool {
    let mut saw_direct = false;
    for raw in chains {
        let tag = raw.trim();
        if tag.is_empty() {
            continue;
        }
        if tag.eq_ignore_ascii_case("direct") {
            saw_direct = true;
            continue;
        }
        if starts_with_ignore_ascii_case(tag, "node-")
            || starts_with_ignore_ascii_case(tag, "xray-")
            || starts_with_ignore_ascii_case(tag, "tailscale")
        {
            return false;
        }
    }
    saw_direct
}

fn reconcile_split_delta(
    total_delta: i64,
    mut direct_delta: i64,
    mut proxy_delta: i64,
    default_direct: bool,
) -> (i64, i64) {
    let total = total_delta.max(0);
    direct_delta = direct_delta.max(0);
    proxy_delta = proxy_delta.max(0);
    let tracked = direct_delta + proxy_delta;
    if total <= tracked {
        return (direct_delta, proxy_delta);
    }
    let rem = total - tracked;
    if tracked > 0 {
        let mut add_direct = ((rem as f64) * (direct_delta as f64 / tracked as f64)).round() as i64;
        if add_direct > rem {
            add_direct = rem;
        }
        direct_delta += add_direct;
        proxy_delta += rem - add_direct;
        return (direct_delta, proxy_delta);
    }
    if default_direct {
        direct_delta += rem;
    } else {
        proxy_delta += rem;
    }
    (direct_delta, proxy_delta)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
pub struct TrafficBucketTotals {
    pub proxy_up: i64,
    pub proxy_down: i64,
    pub direct_up: i64,
    pub direct_down: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficHistoryResponse {
    pub range: String,
    pub granularity: String,
    pub totals: TrafficBucketTotals,
    pub buckets: Vec<TrafficBucket>,
}

struct LedgerInner {
    pending_hourly: HashMap<i64, TrafficBucketTotals>,
    pending_daily: HashMap<i64, TrafficBucketTotals>,
    last_flush: Instant,
    last_prune: Option<Instant>,
}

pub struct TrafficLedger {
    store: Arc<Store>,
    inner: Mutex<LedgerInner>,
    flush_mu: Mutex<()>,
}

fn utc_hour_bucket(t: DateTime<Utc>) -> i64 {
    let ts = t.timestamp();
    ts - ts.rem_euclid(3600)
}

fn utc_day_bucket(t: DateTime<Utc>) -> i64 {
    let ts = t.timestamp();
    ts - ts.rem_euclid(86400)
}

impl TrafficLedger {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            flush_mu: Mutex::new(()),
            inner: Mutex::new(LedgerInner {
                pending_hourly: HashMap::new(),
                pending_daily: HashMap::new(),
                last_flush: Instant::now(),
                last_prune: None,
            }),
        }
    }

    pub fn record(&self, proxy_up: i64, proxy_down: i64, direct_up: i64, direct_down: i64) {
        self.record_at(Utc::now(), proxy_up, proxy_down, direct_up, direct_down);
    }

    pub fn record_at(
        &self,
        at: DateTime<Utc>,
        proxy_up: i64,
        proxy_down: i64,
        direct_up: i64,
        direct_down: i64,
    ) {
        let pu = proxy_up.max(0);
        let pd = proxy_down.max(0);
        let du = direct_up.max(0);
        let dd = direct_down.max(0);
        if pu == 0 && pd == 0 && du == 0 && dd == 0 {
            return;
        }
        let hour_key = utc_hour_bucket(at);
        let day_key = utc_day_bucket(at);
        let mut g = self.inner.lock().unwrap();
        let h = g.pending_hourly.entry(hour_key).or_default();
        h.proxy_up += pu;
        h.proxy_down += pd;
        h.direct_up += du;
        h.direct_down += dd;

        let d = g.pending_daily.entry(day_key).or_default();
        d.proxy_up += pu;
        d.proxy_down += pd;
        d.direct_up += du;
        d.direct_down += dd;
    }

    pub fn maybe_flush(&self) {
        let due = {
            let g = self.inner.lock().unwrap();
            g.last_flush.elapsed() >= Duration::from_secs(60)
                && (!g.pending_hourly.is_empty() || !g.pending_daily.is_empty())
        };
        if due {
            let _ = self.flush();
        }
    }

    pub fn flush(&self) -> Result<(), String> {
        // A periodic flush may have taken its batch out of pending while it
        // writes to SQLite. Shutdown must wait for that write or its requeue.
        let _writer = self.flush_mu.lock().unwrap();
        let (hourly, daily, should_prune) = {
            let mut g = self.inner.lock().unwrap();
            if g.pending_hourly.is_empty() && g.pending_daily.is_empty() {
                g.last_flush = Instant::now();
                return Ok(());
            }
            let h = std::mem::take(&mut g.pending_hourly);
            let d = std::mem::take(&mut g.pending_daily);
            let now = Instant::now();
            g.last_flush = now;
            let should_prune = g
                .last_prune
                .map(|p| now.saturating_duration_since(p) >= Duration::from_secs(3600))
                .unwrap_or(true);
            if should_prune {
                g.last_prune = Some(now);
            }
            (h, d, should_prune)
        };

        let mut batch = Vec::with_capacity(hourly.len() + daily.len());
        for (&ts, v) in &hourly {
            batch.push(TrafficBucket {
                bucket_unix: ts,
                granularity: "hour".into(),
                proxy_up: v.proxy_up,
                proxy_down: v.proxy_down,
                direct_up: v.direct_up,
                direct_down: v.direct_down,
            });
        }
        for (&ts, v) in &daily {
            batch.push(TrafficBucket {
                bucket_unix: ts,
                granularity: "day".into(),
                proxy_up: v.proxy_up,
                proxy_down: v.proxy_down,
                direct_up: v.direct_up,
                direct_down: v.direct_down,
            });
        }
        if let Err(e) = self.store.add_traffic_bucket_deltas(&batch) {
            let mut g = self.inner.lock().unwrap();
            for (ts, v) in hourly {
                let cur = g.pending_hourly.entry(ts).or_default();
                cur.proxy_up += v.proxy_up;
                cur.proxy_down += v.proxy_down;
                cur.direct_up += v.direct_up;
                cur.direct_down += v.direct_down;
            }
            for (ts, v) in daily {
                let cur = g.pending_daily.entry(ts).or_default();
                cur.proxy_up += v.proxy_up;
                cur.proxy_down += v.proxy_down;
                cur.direct_up += v.direct_up;
                cur.direct_down += v.direct_down;
            }
            return Err(e.to_string());
        }
        if should_prune {
            let now = Utc::now();
            let _ = self
                .store
                .prune_traffic_buckets("hour", utc_hour_bucket(now - chrono::Duration::hours(48)));
            let _ = self
                .store
                .prune_traffic_buckets("day", utc_day_bucket(now - chrono::Duration::days(90)));
        }
        Ok(())
    }

    pub fn clear(&self) -> Result<(), String> {
        let _writer = self.flush_mu.lock().unwrap();
        // Pending entries remain intact if SQLite rejects the clear.
        self.store
            .clear_traffic_buckets()
            .map_err(|e| e.to_string())?;
        let mut g = self.inner.lock().unwrap();
        g.pending_hourly.clear();
        g.pending_daily.clear();
        Ok(())
    }

    pub fn query(
        &self,
        range_key: &str,
        now: DateTime<Utc>,
    ) -> Result<TrafficHistoryResponse, String> {
        let (range, granularity, count, step, start_unix) =
            match range_key.trim().to_ascii_lowercase().as_str() {
                "7d" => (
                    "7d",
                    "day",
                    7usize,
                    86400i64,
                    utc_day_bucket(now - chrono::Duration::days(6)),
                ),
                "30d" => (
                    "30d",
                    "day",
                    30usize,
                    86400i64,
                    utc_day_bucket(now - chrono::Duration::days(29)),
                ),
                _ => (
                    "24h",
                    "hour",
                    24usize,
                    3600i64,
                    utc_hour_bucket(now - chrono::Duration::hours(23)),
                ),
            };

        // Stored and pending totals must describe the same flush generation.
        let _writer = self.flush_mu.lock().unwrap();
        let mut by_ts: HashMap<i64, TrafficBucketTotals> = HashMap::with_capacity(count);
        let stored = self
            .store
            .list_traffic_buckets(granularity, start_unix)
            .map_err(|e| e.to_string())?;
        for b in stored {
            let cur = by_ts.entry(b.bucket_unix).or_default();
            cur.proxy_up += b.proxy_up;
            cur.proxy_down += b.proxy_down;
            cur.direct_up += b.direct_up;
            cur.direct_down += b.direct_down;
        }
        {
            let g = self.inner.lock().unwrap();
            let src = if granularity == "day" {
                &g.pending_daily
            } else {
                &g.pending_hourly
            };
            for (&ts, v) in src {
                if ts < start_unix {
                    continue;
                }
                let cur = by_ts.entry(ts).or_default();
                cur.proxy_up += v.proxy_up;
                cur.proxy_down += v.proxy_down;
                cur.direct_up += v.direct_up;
                cur.direct_down += v.direct_down;
            }
        }
        let mut buckets = Vec::with_capacity(count);
        let mut totals = TrafficBucketTotals::default();
        for i in 0..count {
            let ts = start_unix + (i as i64) * step;
            let v = by_ts.get(&ts).copied().unwrap_or_default();
            totals.proxy_up += v.proxy_up;
            totals.proxy_down += v.proxy_down;
            totals.direct_up += v.direct_up;
            totals.direct_down += v.direct_down;
            buckets.push(TrafficBucket {
                bucket_unix: ts,
                granularity: granularity.to_string(),
                proxy_up: v.proxy_up,
                proxy_down: v.proxy_down,
                direct_up: v.direct_up,
                direct_down: v.direct_down,
            });
        }
        Ok(TrafficHistoryResponse {
            range: range.to_string(),
            granularity: granularity.to_string(),
            totals,
            buckets,
        })
    }
}

struct HubState {
    running: bool,
    loop_gen: u64,
    stop_tx: Option<watch::Sender<bool>>,
    last_demand_at: Option<Instant>,
    tracker: TrafficSplitTracker,
    last_rates: TrafficRates,
    last_traffic_json: Option<Arc<str>>,
    last_snap_json: Option<Arc<str>>,
    last_upload_total: i64,
    last_download_total: i64,
    last_snap_at: Option<Instant>,
    last_singbox_pid: u32,
    has_rates: bool,
}

pub struct ConnectionsHub {
    server: std::sync::Weak<ApiServer>,
    traffic_tx: broadcast::Sender<Arc<str>>,
    conn_tx: broadcast::Sender<Arc<str>>,
    state: Mutex<HubState>,
}

impl ConnectionsHub {
    pub fn new(server: &Arc<ApiServer>) -> Arc<Self> {
        let (traffic_tx, _) = broadcast::channel(32);
        let (conn_tx, _) = broadcast::channel(16);
        Arc::new(Self {
            server: Arc::downgrade(server),
            traffic_tx,
            conn_tx,
            state: Mutex::new(HubState {
                running: false,
                loop_gen: 0,
                stop_tx: None,
                last_demand_at: None,
                tracker: TrafficSplitTracker::new(Duration::from_secs(180)),
                last_rates: TrafficRates::default(),
                last_traffic_json: None,
                last_snap_json: None,
                last_upload_total: 0,
                last_download_total: 0,
                last_snap_at: None,
                last_singbox_pid: 0,
                has_rates: false,
            }),
        })
    }

    pub fn subscribe_traffic(
        self: &Arc<Self>,
    ) -> (broadcast::Receiver<Arc<str>>, Option<Arc<str>>) {
        let rx = self.traffic_tx.subscribe();
        let initial = {
            let mut st = self.state.lock().unwrap();
            st.last_demand_at = Some(Instant::now());
            let snap = if st.has_rates
                && st
                    .last_snap_at
                    .map(|t| t.elapsed() < Duration::from_secs(4))
                    .unwrap_or(false)
            {
                st.last_traffic_json.clone().or_else(|| {
                    serde_json::to_string(&st.last_rates)
                        .ok()
                        .map(Arc::<str>::from)
                })
            } else {
                None
            };
            self.ensure_loop_locked(&mut st);
            snap
        };
        (rx, initial)
    }

    pub fn subscribe_connections(
        self: &Arc<Self>,
    ) -> (broadcast::Receiver<Arc<str>>, Option<Arc<str>>) {
        let rx = self.conn_tx.subscribe();
        let initial = {
            let mut st = self.state.lock().unwrap();
            st.last_demand_at = Some(Instant::now());
            let snap = if st
                .last_snap_at
                .map(|t| t.elapsed() < Duration::from_secs(4))
                .unwrap_or(false)
            {
                st.last_snap_json.clone()
            } else {
                None
            };
            self.ensure_loop_locked(&mut st);
            snap
        };
        (rx, initial)
    }

    pub async fn telemetry_rates(
        self: &Arc<Self>,
        singbox_pid: u32,
    ) -> Option<(TrafficRates, i64, i64)> {
        {
            let mut st = self.state.lock().unwrap();
            st.last_demand_at = Some(Instant::now());
            self.ensure_loop_locked(&mut st);
            if st.has_rates
                && st.last_singbox_pid == singbox_pid
                && st
                    .last_snap_at
                    .map(|t| t.elapsed() <= Duration::from_secs(4))
                    .unwrap_or(false)
            {
                return Some((
                    st.last_rates.clone(),
                    st.last_upload_total,
                    st.last_download_total,
                ));
            }
        }
        let server = self.server.upgrade()?;
        let client = server.ensure_orchestrator().clash_client()?;
        let snap = client
            .get_connections(Duration::from_millis(1200))
            .await
            .ok()?;
        let default_direct = server.is_direct_routing_mode();
        let rates = {
            let mut guard = server.android_traffic_mu.lock().unwrap();
            if guard.pid != singbox_pid {
                guard.tracker.reset();
                guard.pid = singbox_pid;
            }
            guard.tracker.update(&snap, Instant::now(), default_direct)
        };
        Some((rates, snap.upload_total, snap.download_total))
    }

    /// Periodically samples `/connections` at low cadence while `sing-box` is running with no
    /// active UI WebSocket subscribers, so 24h/7d/30d traffic history stays populated in the
    /// background without maintaining a 1s streaming connection.
    pub async fn sample_background_for_ledger(self: &Arc<Self>) {
        let Some(server) = self.server.upgrade() else {
            return;
        };
        if server.shutting_down() {
            return;
        }
        let orch = server.ensure_orchestrator();
        let orch_status = orch.status();
        {
            let mut st = self.state.lock().unwrap();
            if !orch_status.running {
                if st.last_singbox_pid != 0 {
                    st.tracker.reset();
                    st.last_singbox_pid = 0;
                    st.has_rates = false;
                }
                return;
            }
            if st.running
                || st
                    .last_snap_at
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(12))
            {
                return;
            }
        }
        let Some(client) = orch.clash_client() else {
            return;
        };
        let Ok(snap) = client.get_connections(Duration::from_secs(2)).await else {
            return;
        };
        let default_direct = server.is_direct_routing_mode();
        let mut st = self.state.lock().unwrap();
        if st.running || server.shutting_down() {
            return;
        }
        if st.last_singbox_pid != orch_status.singbox_pid {
            st.tracker.reset();
            st.last_singbox_pid = orch_status.singbox_pid;
        }
        let (_, deltas) = st
            .tracker
            .update_with_deltas(&snap, Instant::now(), default_direct);
        st.last_upload_total = snap.upload_total;
        st.last_download_total = snap.download_total;
        st.last_snap_at = Some(Instant::now());
        if deltas.proxy_up > 0
            || deltas.proxy_down > 0
            || deltas.direct_up > 0
            || deltas.direct_down > 0
        {
            server.ensure_traffic_ledger().record(
                deltas.proxy_up,
                deltas.proxy_down,
                deltas.direct_up,
                deltas.direct_down,
            );
        }
    }

    pub fn stop(&self) {
        let stop_tx = {
            let mut st = self.state.lock().unwrap();
            st.loop_gen += 1;
            st.running = false;
            st.stop_tx.take()
        };
        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
    }

    fn has_demand_locked(&self, st: &HubState) -> bool {
        if self.traffic_tx.receiver_count() > 0 || self.conn_tx.receiver_count() > 0 {
            return true;
        }
        st.last_demand_at
            .map(|t| t.elapsed() < Duration::from_secs(8))
            .unwrap_or(false)
    }

    fn ensure_loop_locked(self: &Arc<Self>, st: &mut HubState) {
        if st.running || self.server.upgrade().is_none_or(|s| s.shutting_down()) {
            return;
        }
        st.loop_gen += 1;
        let gen = st.loop_gen;
        let (stop_tx, stop_rx) = watch::channel(false);
        st.running = true;
        st.stop_tx = Some(stop_tx);
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            hub.run_loop(gen, stop_rx).await;
        });
    }

    fn publish_sample(
        &self,
        server: &ApiServer,
        gen: u64,
        rates: TrafficRates,
        snap: ConnectionsSnapshot,
        pid: u32,
        deltas: TrafficSplitDeltas,
    ) {
        let traffic_json = if self.traffic_tx.receiver_count() > 0 {
            serde_json::to_string(&rates).ok().map(Arc::<str>::from)
        } else {
            None
        };
        let conn_json = if self.conn_tx.receiver_count() > 0 {
            serde_json::to_string(&snap).ok().map(Arc::<str>::from)
        } else {
            None
        };
        {
            let mut st = self.state.lock().unwrap();
            // stop() takes this same lock before the final ledger flush.
            // A snapshot already in flight must commit before stop or be ignored.
            if !st.running || st.loop_gen != gen {
                return;
            }
            if deltas.proxy_up > 0
                || deltas.proxy_down > 0
                || deltas.direct_up > 0
                || deltas.direct_down > 0
            {
                server.ensure_traffic_ledger().record(
                    deltas.proxy_up,
                    deltas.proxy_down,
                    deltas.direct_up,
                    deltas.direct_down,
                );
            }
            st.last_rates = rates;
            st.last_traffic_json = traffic_json.clone();
            st.last_snap_json = conn_json.clone();
            st.last_upload_total = snap.upload_total;
            st.last_download_total = snap.download_total;
            st.last_snap_at = Some(Instant::now());
            st.last_singbox_pid = pid;
            st.has_rates = true;
        }
        if let Some(txt) = traffic_json {
            let _ = self.traffic_tx.send(txt);
        }
        if let Some(txt) = conn_json {
            let _ = self.conn_tx.send(txt);
        }
    }

    fn update_tracker_and_publish(
        &self,
        server: &ApiServer,
        gen: u64,
        snap: ConnectionsSnapshot,
        pid: u32,
        default_direct: bool,
    ) {
        let (rates, deltas) = {
            let mut st = self.state.lock().unwrap();
            if !st.running || st.loop_gen != gen {
                return;
            }
            if st.last_singbox_pid != pid {
                st.tracker.reset();
            }
            st.tracker
                .update_with_deltas(&snap, Instant::now(), default_direct)
        };
        self.publish_sample(server, gen, rates, snap, pid, deltas);
    }

    async fn run_loop(self: Arc<Self>, gen: u64, mut stop_rx: watch::Receiver<bool>) {
        let mut idle_tick = tokio::time::interval(Duration::from_secs(2));
        idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            if *stop_rx.borrow() {
                break;
            }
            {
                let mut st = self.state.lock().unwrap();
                if !self.has_demand_locked(&st) {
                    if st.loop_gen == gen {
                        st.running = false;
                        st.stop_tx = None;
                    }
                    return;
                }
            }

            let Some(server) = self.server.upgrade() else {
                break;
            };
            let orch = server.ensure_orchestrator();
            let orch_status = orch.status();
            if let Some(client) = orch.clash_client() {
                if orch_status.running {
                    let interval_ms = if server.is_openwrt_router_mode() {
                        2000
                    } else {
                        1000
                    };
                    let mut stream_rx = client.stream_connections(interval_ms);
                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    break;
                                }
                            }
                            maybe_snap = stream_rx.recv() => {
                                let Some(snap) = maybe_snap else {
                                    break;
                                };
                                let default_direct = server.is_direct_routing_mode();
                                self.update_tracker_and_publish(&server, gen, snap, orch_status.singbox_pid, default_direct);
                            }
                            _ = idle_tick.tick() => {
                                let mut st = self.state.lock().unwrap();
                                if !self.has_demand_locked(&st) {
                                    if st.loop_gen == gen {
                                        st.running = false;
                                        st.stop_tx = None;
                                    }
                                    return;
                                }
                            }
                        }
                    }
                }
            }

            if *stop_rx.borrow() {
                break;
            }
            {
                let mut st = self.state.lock().unwrap();
                st.tracker.reset();
            }
            let zero_rates = TrafficRates {
                timestamp: Utc::now().timestamp_millis(),
                ..Default::default()
            };
            self.publish_sample(
                &server,
                gen,
                zero_rates,
                ConnectionsSnapshot::default(),
                0,
                TrafficSplitDeltas::default(),
            );

            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }

        let mut st = self.state.lock().unwrap();
        if st.loop_gen == gen {
            st.running = false;
            st.stop_tx = None;
            if self.has_demand_locked(&st) && !*stop_rx.borrow() {
                self.ensure_loop_locked(&mut st);
            }
        }
    }
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

async fn send_ws_unauthorized_close(socket: &mut WebSocket) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: 4401,
            reason: "session locked".into(),
        })))
        .await;
}

pub struct MaybeWebSocketUpgrade(pub Option<WebSocketUpgrade>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for MaybeWebSocketUpgrade {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            WebSocketUpgrade::from_request_parts(parts, state)
                .await
                .ok(),
        ))
    }
}

pub async fn handle_logs(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    MaybeWebSocketUpgrade(ws): MaybeWebSocketUpgrade,
) -> Result<Response, ApiError> {
    if is_websocket_upgrade(&headers) {
        if let Some(ws_upgrade) = ws {
            if !s.origin_allowed(&headers) {
                return Err(ApiError::new(StatusCode::FORBIDDEN, "origin not allowed"));
            }
            let query = uri.query().map(|q| q.to_string());
            let s_clone = s.clone();
            let hdrs = headers.clone();
            return Ok(ws_upgrade.on_upgrade(move |socket| async move {
                serve_logs_ws(s_clone, hdrs, query, socket).await;
            }));
        }
    }
    let entries = s.ensure_orchestrator().log_history(200);
    Ok(Json(entries).into_response())
}

async fn serve_logs_ws(
    s: Arc<ApiServer>,
    headers: HeaderMap,
    query: Option<String>,
    mut socket: WebSocket,
) {
    let orch = s.ensure_orchestrator();
    let mut rx = orch.subscribe_logs();
    let mut rev_rx = s.auth().map(|a| a.subscribe_revocation());
    let mut ws_shutdown_rx = s.subscribe_ws_shutdown();
    let mut auth_tick = tokio::time::interval(Duration::from_secs(2));
    auth_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if *ws_shutdown_rx.borrow() {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    let mut last_seq = 0u64;
    if !s.ws_auth_active(&headers, "/api/logs", query.as_deref()) {
        send_ws_unauthorized_close(&mut socket).await;
        return;
    }
    for entry in orch.log_history(200) {
        last_seq = entry.seq;
        if let Ok(txt) = serde_json::to_string(&entry) {
            if socket.send(Message::Text(txt.into())).await.is_err() {
                return;
            }
        }
    }

    loop {
        tokio::select! {
            _ = ws_shutdown_rx.changed() => {
                if *ws_shutdown_rx.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            }
            _ = async {
                if let Some(ref mut r) = rev_rx {
                    let _ = r.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if !s.ws_auth_active(&headers, "/api/logs", query.as_deref()) {
                    send_ws_unauthorized_close(&mut socket).await;
                    return;
                }
            }
            _ = auth_tick.tick() => {
                if !s.ws_auth_active(&headers, "/api/logs", query.as_deref()) {
                    send_ws_unauthorized_close(&mut socket).await;
                    return;
                }
            }
            res = rx.recv() => {
                match res {
                    Ok(entry) => {
                        if !s.ws_auth_active(&headers, "/api/logs", query.as_deref()) {
                            send_ws_unauthorized_close(&mut socket).await;
                            return;
                        }
                        if entry.seq <= last_seq {
                            continue;
                        }
                        last_seq = entry.seq;
                        if let Ok(txt) = serde_json::to_string(&entry) {
                            if socket.send(Message::Text(txt.into())).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    _ => {}
                }
            }
        }
    }
}

pub async fn handle_log_export(State(s): State<Arc<ApiServer>>) -> Response {
    let entries = s.ensure_orchestrator().log_history(0);
    let mut lines = Vec::with_capacity(entries.len());
    for e in entries {
        lines.push(format!(
            "[{}] [{}] [{}] {}",
            e.timestamp, e.core, e.level, e.message
        ));
    }
    let body = lines.join("\n");
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static(r#"attachment; filename="prismray.log""#),
    );
    resp
}

pub async fn handle_traffic(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    MaybeWebSocketUpgrade(ws): MaybeWebSocketUpgrade,
) -> Result<Response, ApiError> {
    if is_websocket_upgrade(&headers) {
        if let Some(ws_upgrade) = ws {
            if !s.origin_allowed(&headers) {
                return Err(ApiError::new(StatusCode::FORBIDDEN, "origin not allowed"));
            }
            let query = uri.query().map(|q| q.to_string());
            let s_clone = s.clone();
            let hdrs = headers.clone();
            return Ok(ws_upgrade.on_upgrade(move |socket| async move {
                serve_traffic_ws(s_clone, hdrs, query, socket).await;
            }));
        }
    }
    let Some(client) = s.ensure_orchestrator().clash_client() else {
        return Ok(Json(json!({
            "up": 0, "down": 0, "proxy_up": 0, "proxy_down": 0, "direct_up": 0, "direct_down": 0
        }))
        .into_response());
    };
    match client.get_connections(Duration::from_secs(3)).await {
        Ok(snap) => Ok(Json(json!({
            "up": 0,
            "down": 0,
            "proxy_up": 0,
            "proxy_down": 0,
            "direct_up": 0,
            "direct_down": 0,
            "upload_total": snap.upload_total,
            "download_total": snap.download_total,
        }))
        .into_response()),
        Err(_) => Ok(Json(json!({
            "up": 0, "down": 0, "proxy_up": 0, "proxy_down": 0, "direct_up": 0, "direct_down": 0
        }))
        .into_response()),
    }
}

async fn serve_traffic_ws(
    s: Arc<ApiServer>,
    headers: HeaderMap,
    query: Option<String>,
    mut socket: WebSocket,
) {
    let hub = s.ensure_connections_hub();
    let (mut rx, initial) = hub.subscribe_traffic();
    let mut rev_rx = s.auth().map(|a| a.subscribe_revocation());
    let mut ws_shutdown_rx = s.subscribe_ws_shutdown();
    let mut auth_tick = tokio::time::interval(Duration::from_secs(2));
    auth_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if *ws_shutdown_rx.borrow() {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    if let Some(txt) = initial {
        if !s.ws_auth_active(&headers, "/api/traffic", query.as_deref()) {
            send_ws_unauthorized_close(&mut socket).await;
            return;
        }
        if socket
            .send(Message::Text(txt.as_ref().into()))
            .await
            .is_err()
        {
            return;
        }
    }

    loop {
        tokio::select! {
            _ = ws_shutdown_rx.changed() => {
                if *ws_shutdown_rx.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            }
            _ = async {
                if let Some(ref mut r) = rev_rx {
                    let _ = r.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if !s.ws_auth_active(&headers, "/api/traffic", query.as_deref()) {
                    send_ws_unauthorized_close(&mut socket).await;
                    return;
                }
            }
            _ = auth_tick.tick() => {
                if !s.ws_auth_active(&headers, "/api/traffic", query.as_deref()) {
                    send_ws_unauthorized_close(&mut socket).await;
                    return;
                }
            }
            res = rx.recv() => {
                match res {
                    Ok(txt) => {
                        if !s.ws_auth_active(&headers, "/api/traffic", query.as_deref()) {
                            send_ws_unauthorized_close(&mut socket).await;
                            return;
                        }
                        if socket.send(Message::Text(txt.as_ref().into())).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    _ => {}
                }
            }
        }
    }
}

#[derive(Deserialize, Default)]
pub struct TrafficHistoryQuery {
    #[serde(default)]
    range: String,
}

pub async fn handle_get_traffic_history(
    State(s): State<Arc<ApiServer>>,
    Query(q): Query<TrafficHistoryQuery>,
) -> Result<Json<TrafficHistoryResponse>, ApiError> {
    let resp = s
        .ensure_traffic_ledger()
        .query(&q.range, Utc::now())
        .map_err(ApiError::internal)?;
    Ok(Json(resp))
}

pub async fn handle_delete_traffic_history(
    State(s): State<Arc<ApiServer>>,
) -> Result<Json<Value>, ApiError> {
    s.ensure_traffic_ledger()
        .clear()
        .map_err(ApiError::internal)?;
    Ok(Json(json!({"cleared": true})))
}

pub async fn handle_get_connections(
    State(s): State<Arc<ApiServer>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    MaybeWebSocketUpgrade(ws): MaybeWebSocketUpgrade,
) -> Result<Response, ApiError> {
    if is_websocket_upgrade(&headers) {
        if let Some(ws_upgrade) = ws {
            if !s.origin_allowed(&headers) {
                return Err(ApiError::new(StatusCode::FORBIDDEN, "origin not allowed"));
            }
            let query = uri.query().map(|q| q.to_string());
            let s_clone = s.clone();
            let hdrs = headers.clone();
            return Ok(ws_upgrade.on_upgrade(move |socket| async move {
                serve_connections_ws(s_clone, hdrs, query, socket).await;
            }));
        }
    }
    let Some(client) = s.ensure_orchestrator().clash_client() else {
        return Ok(Json(ConnectionsSnapshot::default()).into_response());
    };
    let snap = client
        .get_connections(Duration::from_secs(5))
        .await
        .map_err(ApiError::bad_gateway)?;
    Ok(Json(snap).into_response())
}

async fn serve_connections_ws(
    s: Arc<ApiServer>,
    headers: HeaderMap,
    query: Option<String>,
    mut socket: WebSocket,
) {
    let hub = s.ensure_connections_hub();
    let (mut rx, initial) = hub.subscribe_connections();
    let mut rev_rx = s.auth().map(|a| a.subscribe_revocation());
    let mut ws_shutdown_rx = s.subscribe_ws_shutdown();
    let mut auth_tick = tokio::time::interval(Duration::from_secs(2));
    auth_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if *ws_shutdown_rx.borrow() {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }

    if let Some(txt) = initial {
        if !s.ws_auth_active(&headers, "/api/connections", query.as_deref()) {
            send_ws_unauthorized_close(&mut socket).await;
            return;
        }
        if socket
            .send(Message::Text(txt.as_ref().into()))
            .await
            .is_err()
        {
            return;
        }
    }

    loop {
        tokio::select! {
            _ = ws_shutdown_rx.changed() => {
                if *ws_shutdown_rx.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            }
            _ = async {
                if let Some(ref mut r) = rev_rx {
                    let _ = r.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if !s.ws_auth_active(&headers, "/api/connections", query.as_deref()) {
                    send_ws_unauthorized_close(&mut socket).await;
                    return;
                }
            }
            _ = auth_tick.tick() => {
                if !s.ws_auth_active(&headers, "/api/connections", query.as_deref()) {
                    send_ws_unauthorized_close(&mut socket).await;
                    return;
                }
            }
            res = rx.recv() => {
                match res {
                    Ok(txt) => {
                        if !s.ws_auth_active(&headers, "/api/connections", query.as_deref()) {
                            send_ws_unauthorized_close(&mut socket).await;
                            return;
                        }
                        if socket.send(Message::Text(txt.as_ref().into())).await.is_err() {
                            return;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                    _ => {}
                }
            }
        }
    }
}

pub async fn handle_delete_all_connections(
    State(s): State<Arc<ApiServer>>,
) -> Result<StatusCode, ApiError> {
    if let Some(client) = s.ensure_orchestrator().clash_client() {
        client
            .close_all_connections(Duration::from_secs(5))
            .await
            .map_err(ApiError::bad_gateway)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn handle_delete_connection(
    State(s): State<Arc<ApiServer>>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let id = id.trim();
    if let Some(client) = s.ensure_orchestrator().clash_client() {
        if id.is_empty() {
            client
                .close_all_connections(Duration::from_secs(5))
                .await
                .map_err(ApiError::bad_gateway)?;
        } else {
            client
                .close_connection(id, Duration::from_secs(5))
                .await
                .map_err(ApiError::bad_gateway)?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

impl ApiServer {
    pub fn ensure_traffic_ledger(&self) -> Arc<TrafficLedger> {
        let mut guard = self.ledger_mu.lock().unwrap();
        if let Some(ref l) = *guard {
            return Arc::clone(l);
        }
        let l = Arc::new(TrafficLedger::new(Arc::clone(&self.store)));
        *guard = Some(Arc::clone(&l));
        l
    }

    pub fn ensure_connections_hub(self: &Arc<Self>) -> Arc<ConnectionsHub> {
        let mut guard = self.conn_hub_mu.lock().unwrap();
        if let Some(ref h) = *guard {
            return Arc::clone(h);
        }
        let _ = self.ensure_traffic_ledger();
        let h = ConnectionsHub::new(self);
        *guard = Some(Arc::clone(&h));
        h
    }

    pub fn stop_hub_and_flush_ledger(&self) {
        let hub = self.conn_hub_mu.lock().unwrap().clone();
        if let Some(h) = hub {
            h.stop();
        }
        let ledger = self.ledger_mu.lock().unwrap().clone();
        if let Some(l) = ledger {
            let _ = l.flush();
        }
    }
}

#[allow(dead_code)]
fn _unused_tz_check() {
    let _ = Utc.timestamp_opt(0, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_merges_pending_deltas_and_clears_both_sources() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("test.db")).unwrap());
        let ledger = TrafficLedger::new(store);
        let now = Utc::now();
        ledger.record_at(now, 7, 0, 0, 0);
        ledger.flush().unwrap();
        ledger.record_at(now, 5, 0, 0, 0);
        for range in ["24h", "7d"] {
            assert_eq!(ledger.query(range, now).unwrap().totals.proxy_up, 12);
        }
        ledger.clear().unwrap();
        ledger.flush().unwrap();
        for range in ["24h", "7d"] {
            assert_eq!(ledger.query(range, now).unwrap().totals.proxy_up, 0);
        }
    }

    #[tokio::test]
    async fn shutdown_drops_stale_samples_and_blocks_late_subscribers() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("test.db")).unwrap());
        let server = ApiServer::new(store, crate::appconfig::AppConfig::default());
        let hub = server.ensure_connections_hub();
        let (mut traffic, _) = hub.subscribe_traffic();
        let gen = hub.state.lock().unwrap().loop_gen;
        let sample = |generation, proxy_up| {
            hub.publish_sample(
                &server,
                generation,
                TrafficRates::default(),
                ConnectionsSnapshot::default(),
                1,
                TrafficSplitDeltas {
                    proxy_up,
                    ..Default::default()
                },
            );
        };
        sample(gen, 12);
        traffic.try_recv().unwrap();
        hub.stop();
        let (_connections, _) = hub.subscribe_connections();
        let current = hub.state.lock().unwrap().loop_gen;
        assert_ne!(current, gen);
        sample(gen, 7);
        assert!(traffic.try_recv().is_err());
        server.signal_ws_shutdown();
        server.stop_hub_and_flush_ledger();
        let _late_traffic = hub.subscribe_traffic();
        let _late_connections = hub.subscribe_connections();
        assert!(!hub.state.lock().unwrap().running);
        sample(current, 5);
        assert!(traffic.try_recv().is_err());
        let ledger = server.ensure_traffic_ledger();
        let inner = ledger.inner.lock().unwrap();
        assert!(inner.pending_hourly.is_empty() && inner.pending_daily.is_empty());
        drop(inner);
        let rows = server.store.list_traffic_buckets("hour", 0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].proxy_up, 12);
    }
}
