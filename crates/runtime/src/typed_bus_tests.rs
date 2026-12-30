use super::{
    BytesCodec, TypedBusHook, TypedConsumer, TypedMessage, TypedProducer, TypedPushWorker,
};
use crate::pubsub_inmemory::InMemoryPubSub;
use orion_contracts::{CancellationToken, DomainError, PubSubPort};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

struct TraceHook(Mutex<Vec<&'static str>>);

impl TypedBusHook for TraceHook {
    fn on_before_publish(&self, _topic: &str, headers: &mut BTreeMap<String, String>) {
        headers.insert(String::from("x-trace"), String::from("tr-42"));
        self.0.lock().expect("lock").push("before_pub");
    }
    fn on_after_publish(
        &self,
        _topic: &str,
        _headers: &BTreeMap<String, String>,
        _outcome: Result<(), &DomainError>,
    ) {
        self.0.lock().expect("lock").push("after_pub");
    }
    fn on_before_process(&self, _topic: &str, _id: &str, headers: &BTreeMap<String, String>) {
        assert_eq!(headers.get("x-trace").map(String::as_str), Some("tr-42"));
        self.0.lock().expect("lock").push("before_proc");
    }
    fn on_after_process(
        &self,
        _topic: &str,
        _id: &str,
        _headers: &BTreeMap<String, String>,
        _outcome: Result<(), &DomainError>,
    ) {
        self.0.lock().expect("lock").push("after_proc");
    }
}

#[test]
fn bus_headers_propagate_and_symmetric_hooks_fire_on_publish_and_process() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("rt");
    rt.block_on(async {
        let port: Arc<dyn PubSubPort> = Arc::new(InMemoryPubSub::new());
        let sender_port = Arc::clone(&port);
        let receiver_port = port;
        let hook = Arc::new(TraceHook(Mutex::new(Vec::new())));
        let sender_hook = Arc::clone(&hook);
        let worker_hook = Arc::clone(&hook);
        let producer = TypedProducer::new(sender_port, "orders", Arc::new(BytesCodec)).with_hook(sender_hook);
        let consumer = TypedConsumer::new(receiver_port, "orders", Arc::new(BytesCodec));
        let worker = TypedPushWorker::new(consumer, 4).with_hook(worker_hook);

        let mut hdrs = BTreeMap::new();
        hdrs.insert(String::from("x-tenant"), String::from("t1"));
        producer
            .publish_with_headers(&b"hello".to_vec(), &hdrs)
            .await
            .expect("pub");

        let token = CancellationToken::new();
        let done = worker
            .run_polls(&token, 1, &|msg: &TypedMessage<Vec<u8>>| {
                assert_eq!(msg.headers.get("x-tenant").map(String::as_str), Some("t1"));
                assert_eq!(msg.headers.get("x-trace").map(String::as_str), Some("tr-42"));
                Ok(())
            })
            .await
            .expect("poll");
        assert_eq!(done, 1);
        assert_eq!(
            *hook.0.lock().expect("lock"),
            vec!["before_pub", "after_pub", "before_proc", "after_proc"]
        );
    });
}
