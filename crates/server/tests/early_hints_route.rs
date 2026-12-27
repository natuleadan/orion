//! Per-route early hints over a real listener.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use orion_server::{AppBuilder, BindAddress, StartMode};

fn ephemeral_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
    listener.local_addr().expect("local addr")
}

fn roundtrip(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read");
    String::from_utf8(response).expect("utf-8")
}

#[test]
fn route_early_hints_emit_only_on_their_route() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let addr = ephemeral_addr();
        let table = orion_server::RouteTable::new()
            .group("pages", orion_server::RoutePolicy::new().with_early_hint("</page.css>; rel=preload; as=style"))
            .route("/page", "pages");
        let factory: Arc<dyn Fn() -> orion_server::Pipeline + Send + Sync> =
            Arc::new(move || orion_server::Pipeline::new().with_route_table(table.clone()));
        let invoker = orion_server::RestRouterInvoker::new()
            .get("/page", |_req| Box::pin(async { Ok(orion_server::respond::text(200, "page")) }))
            .get("/other", |_req| Box::pin(async { Ok(orion_server::respond::text(200, "other")) }));
        let app = AppBuilder::new()
            .with_mode(StartMode::Serve)
            .with_bind(BindAddress::Tcp(addr))
            .with_pipeline_factory(factory)
            .with_early_hint("</global.css>; rel=preload; as=style")
            .with_invoker(Arc::new(invoker))
            .build()
            .expect("built");
        let token = app.cancellation();
        let task = tokio::spawn(async move { app.run().await });
        tokio::time::sleep(Duration::from_millis(60)).await;
        let page = tokio::task::spawn_blocking(move || {
            roundtrip(addr, "GET /page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        })
        .await
        .expect("join page");
        assert!(page.contains("</global.css>"), "{page}");
        assert!(page.contains("</page.css>"), "route hint emitted: {page}");
        assert_eq!(page.matches("103 Early Hints").count(), 2, "{page}");
        let other = tokio::task::spawn_blocking(move || {
            roundtrip(addr, "GET /other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        })
        .await
        .expect("join other");
        assert_eq!(other.matches("103 Early Hints").count(), 1, "{other}");
        assert!(!other.contains("</page.css>"), "route hint must not leak: {other}");
        token.cancel();
        task.await.expect("join").expect("run");
    });
}
