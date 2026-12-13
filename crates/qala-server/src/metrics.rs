//! Process metrics in the Prometheus text format at `GET /metrics`. Off unless `qala serve` gets
//! `QALA_METRICS_TOKEN`; the scraper sends it as `Authorization: Bearer <token>`. Counters are
//! per process: with several nodes, scrape each one. Besides the HTTP counters, the binary can
//! add gauges with [`add_gauge`] (tenant pools, free connection budget, job queue depth).

use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ring::digest::{SHA256, digest};

/// Upper bounds of the request duration buckets, in seconds.
const BUCKETS: [f64; 10] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0];
const CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

struct Metrics {
    in_flight: AtomicI64,
    by_class: [AtomicU64; 5],
    /// Cumulative counts per bucket (`le`), plus `+Inf` at the end.
    buckets: [AtomicU64; BUCKETS.len() + 1],
    /// Sum of durations in microseconds.
    sum_micros: AtomicU64,
}

static METRICS: Metrics = Metrics {
    in_flight: AtomicI64::new(0),
    by_class: [const { AtomicU64::new(0) }; 5],
    buckets: [const { AtomicU64::new(0) }; BUCKETS.len() + 1],
    sum_micros: AtomicU64::new(0),
};

type ReadGauge = Box<dyn Fn() -> i64 + Send + Sync>;

/// Extra gauges: name, help text and a cheap, non-blocking read.
static GAUGES: Mutex<Vec<(&'static str, &'static str, ReadGauge)>> = Mutex::new(Vec::new());

/// Adds a gauge to `/metrics`. `read` runs on every scrape, so it must be cheap and must not
/// block (read an atomic or an in-memory length, not the database). A second gauge with the same
/// name replaces the first.
pub fn add_gauge(
    name: &'static str,
    help: &'static str,
    read: impl Fn() -> i64 + Send + Sync + 'static,
) {
    let mut gauges = GAUGES.lock().unwrap_or_else(|e| e.into_inner());
    gauges.retain(|(n, _, _)| *n != name);
    gauges.push((name, help, Box::new(read)));
}

/// Marks a request as started; dropping the guard records nothing by itself.
pub(crate) struct InFlight;

impl InFlight {
    pub(crate) fn start() -> Self {
        METRICS.in_flight.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        METRICS.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Records a finished request.
pub(crate) fn record(status: StatusCode, took: Duration) {
    let class = usize::from(status.as_u16() / 100).clamp(1, 5) - 1;
    METRICS.by_class[class].fetch_add(1, Ordering::Relaxed);
    let secs = took.as_secs_f64();
    for (i, le) in BUCKETS.iter().enumerate() {
        if secs <= *le {
            METRICS.buckets[i].fetch_add(1, Ordering::Relaxed);
        }
    }
    METRICS.buckets[BUCKETS.len()].fetch_add(1, Ordering::Relaxed);
    let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
    METRICS.sum_micros.fetch_add(micros, Ordering::Relaxed);
}

/// The metrics in the Prometheus text exposition format.
pub fn render() -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let _ = writeln!(
        out,
        "# HELP qala_build_info Build information.\n# TYPE qala_build_info gauge\n\
         qala_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        "# HELP qala_http_requests_in_flight Requests being served.\n\
         # TYPE qala_http_requests_in_flight gauge\nqala_http_requests_in_flight {}",
        METRICS.in_flight.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# HELP qala_http_requests_total Finished requests by status class.\n\
         # TYPE qala_http_requests_total counter"
    );
    for (class, n) in CLASSES.iter().zip(&METRICS.by_class) {
        let _ = writeln!(
            out,
            "qala_http_requests_total{{class=\"{class}\"}} {}",
            load(n)
        );
    }
    let _ = writeln!(
        out,
        "# HELP qala_http_request_duration_seconds Request duration.\n\
         # TYPE qala_http_request_duration_seconds histogram"
    );
    for (le, n) in BUCKETS.iter().zip(&METRICS.buckets) {
        let _ = writeln!(
            out,
            "qala_http_request_duration_seconds_bucket{{le=\"{le}\"}} {}",
            load(n)
        );
    }
    let count = load(&METRICS.buckets[BUCKETS.len()]);
    let _ = writeln!(
        out,
        "qala_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}\n\
         qala_http_request_duration_seconds_sum {}\n\
         qala_http_request_duration_seconds_count {count}",
        load(&METRICS.sum_micros) as f64 / 1e6
    );
    let gauges = GAUGES.lock().unwrap_or_else(|e| e.into_inner());
    for (name, help, read) in gauges.iter() {
        let _ = writeln!(
            out,
            "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {}",
            read()
        );
    }
    out
}

/// Adds `GET /metrics`, readable only with `Authorization: Bearer <token>`. The header and the
/// token are compared as SHA-256 digests, so the comparison time says nothing about the token.
pub fn with_metrics(router: Router, token: String) -> Router {
    let expected = format!("Bearer {token}");
    router.route(
        "/metrics",
        get(move |headers: HeaderMap| {
            let expected = expected.clone();
            async move { scrape(&headers, &expected) }
        }),
    )
}

fn scrape(headers: &HeaderMap, expected: &str) -> Response {
    let given = headers
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes)
        .unwrap_or_default();
    if digest(&SHA256, given).as_ref() != digest(&SHA256, expected.as_bytes()).as_ref() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_show_up_in_the_text() {
        record(StatusCode::OK, Duration::from_millis(3));
        record(StatusCode::NOT_FOUND, Duration::from_secs(20));
        let text = render();
        assert!(text.contains("qala_http_requests_total{class=\"2xx\"}"));
        assert!(text.contains("qala_http_request_duration_seconds_bucket{le=\"+Inf\"}"));
        assert!(text.contains("qala_build_info{version="));
        let inf = text
            .lines()
            .find(|l| l.contains("le=\"+Inf\""))
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap();
        assert!(inf >= 2);
    }

    #[test]
    fn added_gauges_show_up_and_replace_by_name() {
        add_gauge("qala_test_gauge", "A test gauge.", || 7);
        add_gauge("qala_test_gauge", "A test gauge.", || 9);
        let text = render();
        assert!(text.contains("# TYPE qala_test_gauge gauge\nqala_test_gauge 9"));
        assert_eq!(text.matches("qala_test_gauge 7").count(), 0);
    }

    #[test]
    fn scrape_needs_the_token() {
        let expected = "Bearer a-long-enough-token";
        let mut h = HeaderMap::new();
        assert_eq!(scrape(&h, expected).status(), StatusCode::UNAUTHORIZED);
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert_eq!(scrape(&h, expected).status(), StatusCode::UNAUTHORIZED);
        h.insert(header::AUTHORIZATION, HeaderValue::from_static(expected));
        assert_eq!(scrape(&h, expected).status(), StatusCode::OK);
    }
}
