//! Wallet RPC diagnostics. Never retains request parameters or signed bytes.
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
};

#[derive(Default)]
struct Data {
    calls: u64,
    errors: u64,
    methods: HashMap<String, u64>,
    recent: VecDeque<Value>,
}
#[derive(Default)]
pub struct RpcMetrics(Mutex<Data>);
impl RpcMetrics {
    pub fn record(&self, method: &str, code: Option<i64>, elapsed_ms: u128) {
        if method.starts_with("crawler_") {
            return;
        }
        let mut data = self.0.lock().unwrap();
        data.calls += 1;
        if code.is_some() {
            data.errors += 1;
        }
        let key = if data.methods.len() >= 128 && !data.methods.contains_key(method) {
            "other"
        } else {
            method
        };
        *data.methods.entry(key.to_owned()).or_default() += 1;
        let sequence = data.calls;
        data.recent
            .push_back(json!({"id":sequence,"at":chrono::Utc::now().to_rfc3339(),
            "method":method,"ok":code.is_none(),"error_code":code,"duration_ms":elapsed_ms}));
        if data.recent.len() > 100 {
            data.recent.pop_front();
        }
    }
    pub fn snapshot(&self) -> Value {
        let data = self.0.lock().unwrap();
        json!({"calls":data.calls,"errors":data.errors,"methods":data.methods,"recent":data.recent})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monitoring_does_not_count_itself_and_history_is_bounded() {
        let metrics = RpcMetrics::default();
        metrics.record("crawler_rpcStatus", None, 1);
        for _ in 0..110 {
            metrics.record("eth_getBalance", Some(-32000), 3);
        }
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot["calls"], 110);
        assert_eq!(snapshot["errors"], 110);
        assert_eq!(snapshot["recent"].as_array().unwrap().len(), 100);
        assert_eq!(snapshot["recent"][0]["id"], 11);
    }
}

/// Where one request's answer came from (Faults.md 5), returned to the local
/// caller in the `x-iceberg-source` response header, one entry per answer of
/// a batch, in order:
/// - `verified`: local state, local execution or peer data, all checked
///   against a block the light client verified;
/// - `provisional`: the same, at a provisional block above the verified head
///   (its header from a peer, its hash from the provider);
/// - `provider`: the provider's answer, not checked here (also when only part
///   of it came from the provider).
/// Each request (and each item of a batch) has its own marker, so concurrent
/// requests cannot see each other's. Nothing is logged or kept.
pub mod source {
    use std::cell::Cell;

    pub const PROVISIONAL: u8 = 1;
    pub const PROVIDER: u8 = 2;
    pub const HEADER: &str = "x-iceberg-source";

    tokio::task_local! {
        static SOURCE: Cell<u8>;
    }

    /// Records that the current request's answer depends on `bit`. Outside a
    /// request (background work) it does nothing.
    pub fn mark(bit: u8) {
        let _ = SOURCE.try_with(|source| source.set(source.get() | bit));
    }

    /// Removes `bit` again (an attempt whose answer was not used).
    pub fn unmark(bit: u8) {
        let _ = SOURCE.try_with(|source| source.set(source.get() & !bit));
    }

    /// Runs one request and returns its answer with its marker.
    pub async fn traced<F: std::future::Future>(request: F) -> (F::Output, u8) {
        SOURCE.scope(Cell::new(0), async move {
            let output = request.await;
            (output, SOURCE.with(Cell::get))
        }).await
    }

    pub fn label(bits: u8) -> &'static str {
        if bits & PROVIDER != 0 {
            "provider"
        } else if bits & PROVISIONAL != 0 {
            "provisional"
        } else {
            "verified"
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test]
        async fn each_request_keeps_its_own_marker_and_the_weakest_source_wins() {
            let (_, a) = traced(async { mark(PROVISIONAL); }).await;
            let (_, b) = traced(async { mark(PROVISIONAL); mark(PROVIDER); }).await;
            let (_, c) = traced(async {}).await;
            assert_eq!((label(a), label(b), label(c)), ("provisional", "provider", "verified"));
            let both = futures_util::future::join(traced(async { mark(PROVIDER); }), traced(async {})).await;
            assert_eq!((label(both.0.1), label(both.1.1)), ("provider", "verified"));
            let (_, d) = traced(async { mark(PROVIDER); unmark(PROVIDER); }).await;
            assert_eq!(label(d), "verified");
            mark(PROVIDER); // outside a request: no panic
        }
    }
}
