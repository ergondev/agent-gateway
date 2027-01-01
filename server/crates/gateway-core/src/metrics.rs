use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::drain::DrainController;

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub const METRIC_REQUESTS_TOTAL: &str = "agent_gateway_requests_total";
pub const METRIC_REQUEST_DURATION_SECONDS: &str = "agent_gateway_request_duration_seconds";
pub const METRIC_INFLIGHT_REQUESTS: &str = "agent_gateway_inflight_requests";
pub const METRIC_READY: &str = "agent_gateway_ready";
pub const METRIC_DRAIN_PHASE: &str = "agent_gateway_drain_phase";
pub const METRIC_GUARD_REJECTIONS_TOTAL: &str = "agent_gateway_guard_rejections_total";
pub const METRIC_STREAM_ERRORS_TOTAL: &str = "agent_gateway_stream_errors_total";
pub const METRIC_UPSTREAMS_CONFIGURED: &str = "agent_gateway_upstreams_configured";
pub const METRIC_TRANSCRIPTS_PERSISTED_TOTAL: &str = "agent_gateway_transcripts_persisted_total";
pub const METRIC_TRANSCRIPTS_SPOOLED_TOTAL: &str = "agent_gateway_transcripts_spooled_total";
pub const METRIC_TRANSCRIPTS_DROPPED_TOTAL: &str = "agent_gateway_transcripts_dropped_total";
pub const METRIC_TRANSCRIPTS_QUEUED_BYTES: &str = "agent_gateway_transcripts_queued_bytes";
#[rustfmt::skip]
pub const METRIC_TRANSCRIPTS_SPOOL_QUEUED_BYTES: &str = "agent_gateway_transcripts_spool_queued_bytes";
#[rustfmt::skip]
pub const METRIC_S3_PARQUET_FLUSHES_TOTAL: &str = "agent_gateway_s3_parquet_flushes_total";
#[rustfmt::skip]
pub const METRIC_S3_PARQUET_FLUSH_ERRORS_TOTAL: &str = "agent_gateway_s3_parquet_flush_errors_total";
#[rustfmt::skip]
pub const METRIC_S3_PARQUET_DROPPED_ROWS_TOTAL: &str = "agent_gateway_s3_parquet_dropped_rows_total";
#[rustfmt::skip]
pub const METRIC_S3_MIRROR_DROPPED_TOTAL: &str = "agent_gateway_s3_mirror_dropped_total";
#[rustfmt::skip]
pub const METRIC_S3_CHUNKS_UPLOADED_TOTAL: &str = "agent_gateway_s3_chunks_uploaded_total";
#[rustfmt::skip]
pub const METRIC_S3_CHUNKS_DEDUPED_TOTAL: &str = "agent_gateway_s3_chunks_deduped_total";
pub const METRIC_PROJECT_ATTRIBUTION_TOTAL: &str = "agent_gateway_project_attribution_total";
pub const METRIC_EFFICIENCY_OUTCOMES_TOTAL: &str = "agent_gateway_efficiency_outcomes_total";

/// Single source of truth for every exported Prometheus metric family name.
pub const METRIC_NAMES: &[&str] = &[
    METRIC_REQUESTS_TOTAL,
    METRIC_REQUEST_DURATION_SECONDS,
    METRIC_INFLIGHT_REQUESTS,
    METRIC_READY,
    METRIC_DRAIN_PHASE,
    METRIC_GUARD_REJECTIONS_TOTAL,
    METRIC_STREAM_ERRORS_TOTAL,
    METRIC_UPSTREAMS_CONFIGURED,
    METRIC_TRANSCRIPTS_PERSISTED_TOTAL,
    METRIC_TRANSCRIPTS_SPOOLED_TOTAL,
    METRIC_TRANSCRIPTS_DROPPED_TOTAL,
    METRIC_TRANSCRIPTS_QUEUED_BYTES,
    METRIC_TRANSCRIPTS_SPOOL_QUEUED_BYTES,
    METRIC_S3_PARQUET_FLUSHES_TOTAL,
    METRIC_S3_PARQUET_FLUSH_ERRORS_TOTAL,
    METRIC_S3_PARQUET_DROPPED_ROWS_TOTAL,
    METRIC_S3_MIRROR_DROPPED_TOTAL,
    METRIC_S3_CHUNKS_UPLOADED_TOTAL,
    METRIC_S3_CHUNKS_DEDUPED_TOTAL,
    METRIC_PROJECT_ATTRIBUTION_TOTAL,
    METRIC_EFFICIENCY_OUTCOMES_TOTAL,
];

/// Maps HTTP method strings to a fixed low-cardinality allowlist.
pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

const DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RequestKey {
    method: String,
    route: String,
    status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RouteKey {
    method: String,
    route: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GuardRejectionKey {
    track: String,
    reason: String,
}

struct HistogramState {
    buckets: Vec<u64>,
    count: u64,
    sum: f64,
}

impl Default for HistogramState {
    fn default() -> Self {
        Self {
            buckets: vec![0; DURATION_BUCKETS.len()],
            count: 0,
            sum: 0.0,
        }
    }
}

impl HistogramState {
    fn observe(&mut self, secs: f64) {
        for (idx, bound) in DURATION_BUCKETS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[idx] += 1;
            }
        }
        self.count += 1;
        self.sum += secs;
    }
}

#[derive(Default)]
struct MetricsInner {
    requests_total: BTreeMap<RequestKey, u64>,
    request_duration: BTreeMap<RouteKey, HistogramState>,
    guard_rejections: BTreeMap<GuardRejectionKey, u64>,
    stream_errors: BTreeMap<String, u64>,
    project_attribution: BTreeMap<String, u64>,
    efficiency_outcomes: BTreeMap<String, u64>,
}

pub struct MetricsRegistry {
    inner: Mutex<MetricsInner>,
    upstreams_configured: AtomicU64,
    transcripts_persisted: AtomicU64,
    transcripts_spooled: AtomicU64,
    transcripts_dropped: AtomicU64,
    transcripts_queued_bytes: AtomicU64,
    transcripts_spool_queued_bytes: AtomicU64,
    s3_parquet_flushes: AtomicU64,
    s3_parquet_flush_errors: AtomicU64,
    s3_parquet_dropped_rows: AtomicU64,
    s3_mirror_dropped: AtomicU64,
    s3_chunks_uploaded: AtomicU64,
    s3_chunks_deduped: AtomicU64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MetricsInner::default()),
            upstreams_configured: AtomicU64::new(0),
            transcripts_persisted: AtomicU64::new(0),
            transcripts_spooled: AtomicU64::new(0),
            transcripts_dropped: AtomicU64::new(0),
            transcripts_queued_bytes: AtomicU64::new(0),
            transcripts_spool_queued_bytes: AtomicU64::new(0),
            s3_parquet_flushes: AtomicU64::new(0),
            s3_parquet_flush_errors: AtomicU64::new(0),
            s3_parquet_dropped_rows: AtomicU64::new(0),
            s3_mirror_dropped: AtomicU64::new(0),
            s3_chunks_uploaded: AtomicU64::new(0),
            s3_chunks_deduped: AtomicU64::new(0),
        }
    }

    pub fn set_upstreams_configured(&self, count: usize) {
        self.upstreams_configured
            .store(count as u64, Ordering::Relaxed);
    }

    /// Synchronises S3 Parquet writer and chunk deduplication counters from the active store.
    pub fn set_s3_stats(
        &self,
        flushes: u64,
        flush_errors: u64,
        dropped_rows: u64,
        mirror_dropped: u64,
        chunks_uploaded: u64,
        chunks_deduped: u64,
    ) {
        self.s3_parquet_flushes.store(flushes, Ordering::Relaxed);
        self.s3_parquet_flush_errors
            .store(flush_errors, Ordering::Relaxed);
        self.s3_parquet_dropped_rows
            .store(dropped_rows, Ordering::Relaxed);
        self.s3_mirror_dropped
            .store(mirror_dropped, Ordering::Relaxed);
        self.s3_chunks_uploaded
            .store(chunks_uploaded, Ordering::Relaxed);
        self.s3_chunks_deduped
            .store(chunks_deduped, Ordering::Relaxed);
    }

    /// Synchronises transcript recorder counters/gauges from the live `TranscriptRecorder`.
    pub fn set_transcript_stats(
        &self,
        persisted: u64,
        spooled: u64,
        dropped: u64,
        queued_bytes: u64,
        spool_queued_bytes: u64,
    ) {
        self.transcripts_persisted
            .store(persisted, Ordering::Relaxed);
        self.transcripts_spooled.store(spooled, Ordering::Relaxed);
        self.transcripts_dropped.store(dropped, Ordering::Relaxed);
        self.transcripts_queued_bytes
            .store(queued_bytes, Ordering::Relaxed);
        self.transcripts_spool_queued_bytes
            .store(spool_queued_bytes, Ordering::Relaxed);
    }

    pub fn record_request(&self, method: &str, route: &str, status: u16, duration: Duration) {
        let normalized_method = normalize_http_method(method);
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let req_key = RequestKey {
            method: normalized_method.to_string(),
            route: route.to_string(),
            status: status.to_string(),
        };
        *inner.requests_total.entry(req_key).or_insert(0) += 1;

        let route_key = RouteKey {
            method: normalized_method.to_string(),
            route: route.to_string(),
        };
        inner
            .request_duration
            .entry(route_key)
            .or_default()
            .observe(duration.as_secs_f64());
    }

    pub fn record_guard_rejection(&self, track: &str, reason: &str) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = GuardRejectionKey {
            track: track.to_string(),
            reason: reason.to_string(),
        };
        *inner.guard_rejections.entry(key).or_insert(0) += 1;
    }

    /// Counts errors inside a response stream. `/metrics` has no login, so the label is the provider
    /// and never the upstream name that the operator chose.
    pub fn record_stream_errors(&self, provider: &str, count: u64) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *inner.stream_errors.entry(provider.to_string()).or_insert(0) += count;
    }

    /// Counts how each request resolved its `project` attribution (`header`, `app_default`, `app_id`, `rejected_missing`).
    pub fn record_project_attribution(&self, source: crate::attribution::ProjectAttributionSource) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *inner
            .project_attribution
            .entry(source.as_str().to_string())
            .or_insert(0) += 1;
    }

    /// Counts a request rejected for missing required `x-gateway-project` attribution (`source="rejected_missing"`).
    pub fn record_project_attribution_rejected(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *inner
            .project_attribution
            .entry("rejected_missing".to_string())
            .or_insert(0) += 1;
    }

    /// Counts a recorded efficiency verification outcome by normalized outcome label
    /// (`passed`, `failed`, `partial`, `aborted`). Low cardinality only.
    pub fn record_efficiency_outcome(&self, outcome: &str) {
        let normalized = match outcome {
            "passed" => "passed",
            "failed" => "failed",
            "partial" => "partial",
            "aborted" => "aborted",
            _ => "other",
        };
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *inner
            .efficiency_outcomes
            .entry(normalized.to_string())
            .or_insert(0) += 1;
    }

    pub fn render_prometheus(&self, drain: &DrainController) -> String {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = String::with_capacity(1024);

        let _ = writeln!(
            out,
            "# HELP {METRIC_REQUESTS_TOTAL} Total HTTP requests handled by agent-gateway."
        );
        let _ = writeln!(out, "# TYPE {METRIC_REQUESTS_TOTAL} counter");
        for (key, count) in &inner.requests_total {
            let _ = writeln!(
                out,
                "{METRIC_REQUESTS_TOTAL}{{method=\"{}\",route=\"{}\",status=\"{}\"}} {count}",
                escape_label(&key.method),
                escape_label(&key.route),
                escape_label(&key.status),
            );
        }

        let _ = writeln!(
            out,
            "# HELP {METRIC_REQUEST_DURATION_SECONDS} HTTP request duration in seconds."
        );
        let _ = writeln!(out, "# TYPE {METRIC_REQUEST_DURATION_SECONDS} histogram");
        for (key, hist) in &inner.request_duration {
            let method = escape_label(&key.method);
            let route = escape_label(&key.route);
            for (bound, bucket_count) in DURATION_BUCKETS.iter().zip(hist.buckets.iter()) {
                let _ = writeln!(
                    out,
                    "{METRIC_REQUEST_DURATION_SECONDS}_bucket{{method=\"{method}\",route=\"{route}\",le=\"{bound}\"}} {bucket_count}"
                );
            }
            let _ = writeln!(
                out,
                "{METRIC_REQUEST_DURATION_SECONDS}_bucket{{method=\"{method}\",route=\"{route}\",le=\"+Inf\"}} {}",
                hist.count
            );
            let _ = writeln!(
                out,
                "{METRIC_REQUEST_DURATION_SECONDS}_sum{{method=\"{method}\",route=\"{route}\"}} {}",
                hist.sum
            );
            let _ = writeln!(
                out,
                "{METRIC_REQUEST_DURATION_SECONDS}_count{{method=\"{method}\",route=\"{route}\"}} {}",
                hist.count
            );
        }

        let _ = writeln!(
            out,
            "# HELP {METRIC_INFLIGHT_REQUESTS} Current number of in-flight HTTP requests."
        );
        let _ = writeln!(out, "# TYPE {METRIC_INFLIGHT_REQUESTS} gauge");
        let _ = writeln!(out, "{METRIC_INFLIGHT_REQUESTS} {}", drain.inflight_count());

        let _ = writeln!(
            out,
            "# HELP {METRIC_READY} Whether the gateway is ready to accept traffic (1=ready, 0=not ready)."
        );
        let _ = writeln!(out, "# TYPE {METRIC_READY} gauge");
        let _ = writeln!(
            out,
            "{METRIC_READY} {}",
            if drain.is_ready() { 1 } else { 0 }
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_DRAIN_PHASE} Current drain phase (0=serving, 1=draining_readiness, 2=draining_inflight, 3=stopped)."
        );
        let _ = writeln!(out, "# TYPE {METRIC_DRAIN_PHASE} gauge");
        let _ = writeln!(
            out,
            "{METRIC_DRAIN_PHASE} {}",
            drain.phase().as_gauge_value()
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_GUARD_REJECTIONS_TOTAL} Total credential/provider guard rejections."
        );
        let _ = writeln!(out, "# TYPE {METRIC_GUARD_REJECTIONS_TOTAL} counter");
        for (key, count) in &inner.guard_rejections {
            let _ = writeln!(
                out,
                "{METRIC_GUARD_REJECTIONS_TOTAL}{{track=\"{}\",reason=\"{}\"}} {count}",
                escape_label(&key.track),
                escape_label(&key.reason),
            );
        }

        let _ = writeln!(
            out,
            "# HELP {METRIC_STREAM_ERRORS_TOTAL} Total mid-stream error events observed inside HTTP 200 SSE responses."
        );
        let _ = writeln!(out, "# TYPE {METRIC_STREAM_ERRORS_TOTAL} counter");
        for (provider, count) in &inner.stream_errors {
            let _ = writeln!(
                out,
                "{METRIC_STREAM_ERRORS_TOTAL}{{provider=\"{}\"}} {count}",
                escape_label(provider),
            );
        }

        let _ = writeln!(
            out,
            "# HELP {METRIC_UPSTREAMS_CONFIGURED} Number of configured upstream providers."
        );
        let _ = writeln!(out, "# TYPE {METRIC_UPSTREAMS_CONFIGURED} gauge");
        let _ = writeln!(
            out,
            "{METRIC_UPSTREAMS_CONFIGURED} {}",
            self.upstreams_configured.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_TRANSCRIPTS_PERSISTED_TOTAL} Total transcript records persisted to primary storage."
        );
        let _ = writeln!(out, "# TYPE {METRIC_TRANSCRIPTS_PERSISTED_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_TRANSCRIPTS_PERSISTED_TOTAL} {}",
            self.transcripts_persisted.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_TRANSCRIPTS_SPOOLED_TOTAL} Total transcript records spooled to local disk after primary store failure or queue overflow."
        );
        let _ = writeln!(out, "# TYPE {METRIC_TRANSCRIPTS_SPOOLED_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_TRANSCRIPTS_SPOOLED_TOTAL} {}",
            self.transcripts_spooled.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_TRANSCRIPTS_DROPPED_TOTAL} Total transcript records lost because neither primary storage nor disk spooling succeeded."
        );
        let _ = writeln!(out, "# TYPE {METRIC_TRANSCRIPTS_DROPPED_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_TRANSCRIPTS_DROPPED_TOTAL} {}",
            self.transcripts_dropped.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_TRANSCRIPTS_QUEUED_BYTES} Current bytes held in memory by queued or in-flight transcript captures."
        );
        let _ = writeln!(out, "# TYPE {METRIC_TRANSCRIPTS_QUEUED_BYTES} gauge");
        let _ = writeln!(
            out,
            "{METRIC_TRANSCRIPTS_QUEUED_BYTES} {}",
            self.transcripts_queued_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_TRANSCRIPTS_SPOOL_QUEUED_BYTES} Current bytes held in memory by queued background overflow spool tasks."
        );
        let _ = writeln!(out, "# TYPE {METRIC_TRANSCRIPTS_SPOOL_QUEUED_BYTES} gauge");
        let _ = writeln!(
            out,
            "{METRIC_TRANSCRIPTS_SPOOL_QUEUED_BYTES} {}",
            self.transcripts_spool_queued_bytes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_S3_PARQUET_FLUSHES_TOTAL} Total buffered Parquet part files flushed to S3-compatible storage."
        );
        let _ = writeln!(out, "# TYPE {METRIC_S3_PARQUET_FLUSHES_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_S3_PARQUET_FLUSHES_TOTAL} {}",
            self.s3_parquet_flushes.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_S3_PARQUET_FLUSH_ERRORS_TOTAL} Total failed attempts to flush buffered Parquet part files to S3-compatible storage."
        );
        let _ = writeln!(out, "# TYPE {METRIC_S3_PARQUET_FLUSH_ERRORS_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_S3_PARQUET_FLUSH_ERRORS_TOTAL} {}",
            self.s3_parquet_flush_errors.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_S3_PARQUET_DROPPED_ROWS_TOTAL} Total Parquet rows dropped after exceeding retry buffer caps or failing both S3 flush and local spill."
        );
        let _ = writeln!(out, "# TYPE {METRIC_S3_PARQUET_DROPPED_ROWS_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_S3_PARQUET_DROPPED_ROWS_TOTAL} {}",
            self.s3_parquet_dropped_rows.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_S3_MIRROR_DROPPED_TOTAL} Total dual-write transcript or usage mirror items dropped due to queue/byte caps, mirror errors, or shutdown timeout."
        );
        let _ = writeln!(out, "# TYPE {METRIC_S3_MIRROR_DROPPED_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_S3_MIRROR_DROPPED_TOTAL} {}",
            self.s3_mirror_dropped.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_S3_CHUNKS_UPLOADED_TOTAL} Total unique content-addressed FastCDC chunks uploaded to S3-compatible storage."
        );
        let _ = writeln!(out, "# TYPE {METRIC_S3_CHUNKS_UPLOADED_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_S3_CHUNKS_UPLOADED_TOTAL} {}",
            self.s3_chunks_uploaded.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_S3_CHUNKS_DEDUPED_TOTAL} Total content-addressed FastCDC chunk uploads skipped via deduplication cache or HEAD check."
        );
        let _ = writeln!(out, "# TYPE {METRIC_S3_CHUNKS_DEDUPED_TOTAL} counter");
        let _ = writeln!(
            out,
            "{METRIC_S3_CHUNKS_DEDUPED_TOTAL} {}",
            self.s3_chunks_deduped.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP {METRIC_PROJECT_ATTRIBUTION_TOTAL} Total requests by project attribution outcome (header, app_default, app_id, rejected_missing)."
        );
        let _ = writeln!(out, "# TYPE {METRIC_PROJECT_ATTRIBUTION_TOTAL} counter");
        for (source, count) in &inner.project_attribution {
            let _ = writeln!(
                out,
                "{METRIC_PROJECT_ATTRIBUTION_TOTAL}{{source=\"{}\"}} {count}",
                escape_label(source),
            );
        }

        let _ = writeln!(
            out,
            "# HELP {METRIC_EFFICIENCY_OUTCOMES_TOTAL} Total recorded efficiency verification outcomes by outcome (passed, failed, partial, aborted)."
        );
        let _ = writeln!(out, "# TYPE {METRIC_EFFICIENCY_OUTCOMES_TOTAL} counter");
        for (outcome, count) in &inner.efficiency_outcomes {
            let _ = writeln!(
                out,
                "{METRIC_EFFICIENCY_OUTCOMES_TOTAL}{{outcome=\"{}\"}} {count}",
                escape_label(outcome),
            );
        }

        out
    }
}

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}
