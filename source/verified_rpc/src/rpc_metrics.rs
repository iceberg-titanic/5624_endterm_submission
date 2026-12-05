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
