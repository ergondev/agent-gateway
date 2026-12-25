//! Counts tunnels and their traffic.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// Traffic of one app to one target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelTotals {
    pub opened: u64,
    pub active: u64,
    /// Bytes from the client to the target.
    pub sent_bytes: u64,
    /// Bytes from the target to the client.
    pub received_bytes: u64,
}

#[derive(Debug, Default)]
struct Counters {
    opened: AtomicU64,
    active: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
}

impl Counters {
    fn totals(&self) -> TunnelTotals {
        TunnelTotals {
            opened: self.opened.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            sent_bytes: self.sent.load(Ordering::Relaxed),
            received_bytes: self.received.load(Ordering::Relaxed),
        }
    }
}

/// Live totals of every tunnel since the gateway started.
#[derive(Debug, Default)]
pub struct TunnelMeter {
    routes: Mutex<BTreeMap<(String, String), Arc<Counters>>>,
    refusals: Mutex<BTreeMap<&'static str, u64>>,
}

/// One open tunnel. The active count falls when it is dropped.
#[derive(Debug)]
pub(super) struct OpenTunnel {
    route: Arc<Counters>,
    sent: AtomicU64,
    received: AtomicU64,
}

impl OpenTunnel {
    pub fn add_sent(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
        self.route.sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn add_received(&self, bytes: usize) {
        self.received.fetch_add(bytes as u64, Ordering::Relaxed);
        self.route
            .received
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Bytes that this tunnel sent and received.
    pub fn bytes(&self) -> (u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.received.load(Ordering::Relaxed),
        )
    }
}

impl Drop for OpenTunnel {
    fn drop(&mut self) {
        self.route.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TunnelMeter {
    /// Totals of one app and one `host:port` target.
    pub fn totals(&self, app: &str, target: &str) -> TunnelTotals {
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        routes
            .get(&(app.to_string(), target.to_string()))
            .map(|counters| counters.totals())
            .unwrap_or_default()
    }

    /// How often the proxy refused a request for `reason`.
    pub fn refusals(&self, reason: &str) -> u64 {
        let refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        refusals.get(reason).copied().unwrap_or_default()
    }

    pub(super) fn open(&self, app: &str, target: &str) -> OpenTunnel {
        let mut routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        let counters = routes
            .entry((app.to_string(), target.to_string()))
            .or_default();
        counters.opened.fetch_add(1, Ordering::Relaxed);
        counters.active.fetch_add(1, Ordering::Relaxed);
        OpenTunnel {
            route: Arc::clone(counters),
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
        }
    }

    pub(super) fn refuse(&self, reason: &'static str) {
        let mut refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        *refusals.entry(reason).or_default() += 1;
    }

    /// Renders the totals in the Prometheus text format.
    ///
    /// Label values need no escaping. App names and allowlist hosts cannot hold a quote, a
    /// backslash or a line break.
    pub fn render_prometheus(&self) -> String {
        type Read = fn(&TunnelTotals) -> u64;
        const FAMILIES: [(&str, &str, &str, Read); 4] = [
            ("tunnels_total", "counter", "CONNECT tunnels opened.", |t| {
                t.opened
            }),
            (
                "tunnels_active",
                "gauge",
                "CONNECT tunnels open now.",
                |t| t.active,
            ),
            (
                "sent_bytes_total",
                "counter",
                "Bytes sent to CONNECT targets.",
                |t| t.sent_bytes,
            ),
            (
                "received_bytes_total",
                "counter",
                "Bytes received from CONNECT targets.",
                |t| t.received_bytes,
            ),
        ];
        let mut out = String::new();
        let routes = self.routes.lock().unwrap_or_else(PoisonError::into_inner);
        for (name, kind, help, read) in FAMILIES {
            let _ = writeln!(out, "# HELP agent_gateway_connect_{name} {help}");
            let _ = writeln!(out, "# TYPE agent_gateway_connect_{name} {kind}");
            for ((app, target), counters) in routes.iter() {
                let value = read(&counters.totals());
                let _ = writeln!(
                    out,
                    "agent_gateway_connect_{name}{{app=\"{app}\",target=\"{target}\"}} {value}"
                );
            }
        }
        let name = "agent_gateway_connect_refusals_total";
        let _ = writeln!(out, "# HELP {name} CONNECT requests refused.");
        let _ = writeln!(out, "# TYPE {name} counter");
        let refusals = self.refusals.lock().unwrap_or_else(PoisonError::into_inner);
        for (reason, count) in refusals.iter() {
            let _ = writeln!(out, "{name}{{reason=\"{reason}\"}} {count}");
        }
        out
    }
}
