use hudsucker::{
    Body,
    HttpContext,
    HttpHandler,
    Proxy,
    RequestOrResponse,
    certificate_authority::RcgenAuthority,
    hyper::Request,
    rcgen::{Issuer, KeyPair},
    rustls::crypto::aws_lc_rs,
};
use std::{
    num::NonZeroUsize,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::Notify,
};

mod common;

fn build_ca() -> RcgenAuthority {
    let key_pair = include_str!("../examples/ca/hudsucker.key");
    let ca_cert = include_str!("../examples/ca/hudsucker.cer");
    let key_pair = KeyPair::from_pem(key_pair).expect("Failed to parse private key");
    let issuer =
        Issuer::from_ca_cert_pem(ca_cert, key_pair).expect("Failed to parse CA certificate");

    RcgenAuthority::new(issuer, 1000, aws_lc_rs::default_provider())
}

#[test]
fn rejects_a_connection_limit_above_the_runtime_capacity() {
    let result = Proxy::builder()
        .with_addr("127.0.0.1:0".parse().unwrap())
        .with_ca(build_ca())
        .with_http_connector(common::http_connector())
        .with_max_concurrent_connections(
            NonZeroUsize::new(tokio::sync::Semaphore::MAX_PERMITS + 1).unwrap(),
        )
        .build();

    assert!(result.is_err());
}

#[derive(Clone)]
struct BlockingHandler {
    started: Arc<Notify>,
    release: Arc<Notify>,
}

impl HttpHandler for BlockingHandler {
    fn handle_request(
        &mut self,
        _context: &HttpContext,
        request: Request<Body>,
    ) -> impl Future<Output = RequestOrResponse> + Send {
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        async move {
            started.notify_one();
            release.notified().await;
            request.into()
        }
    }
}

#[tokio::test]
async fn graceful_shutdown_timeout_closes_an_active_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let started = Arc::new(Notify::new());
    let handler = BlockingHandler {
        started: Arc::clone(&started),
        release: Arc::new(Notify::new()),
    };
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(build_ca())
        .with_http_connector(common::http_connector())
        .with_http_handler(handler)
        .with_graceful_shutdown(async move {
            shutdown_rx.await.unwrap_or_default();
        })
        .with_graceful_shutdown_timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let proxy_task = tokio::spawn(proxy.start());
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET http://example.invalid/ HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
        .await
        .unwrap();
    started.notified().await;

    shutdown_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), proxy_task)
        .await
        .expect("proxy shutdown must be bounded")
        .unwrap()
        .unwrap();

    let mut byte = [0_u8; 1];
    assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn graceful_shutdown_closes_a_detached_connect_tunnel() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let remote_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_address = remote_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(build_ca())
        .with_http_connector(common::http_connector())
        .with_graceful_shutdown(async move {
            shutdown_rx.await.unwrap_or_default();
        })
        .with_graceful_shutdown_timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let proxy_task = tokio::spawn(proxy.start());
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!("CONNECT {remote_address} HTTP/1.1\r\nHost: {remote_address}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response_head = Vec::new();
    while !response_head.ends_with(b"\r\n\r\n") {
        response_head.push(client.read_u8().await.unwrap());
    }
    assert!(response_head.starts_with(b"HTTP/1.1 200"));
    client.write_all(b"PING").await.unwrap();
    let (mut remote, _) = remote_listener.accept().await.unwrap();
    let mut ping = [0_u8; 4];
    remote.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"PING");

    shutdown_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), proxy_task)
        .await
        .expect("proxy shutdown must include CONNECT tunnels")
        .unwrap()
        .unwrap();

    let mut byte = [0_u8; 1];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    assert_eq!(remote.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn connect_tunnel_retains_its_connection_limit_permit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let remote_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_address = remote_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(build_ca())
        .with_http_connector(common::http_connector())
        .with_max_concurrent_connections(NonZeroUsize::new(1).unwrap())
        .with_graceful_shutdown(async move {
            shutdown_rx.await.unwrap_or_default();
        })
        .build()
        .unwrap();
    let proxy_task = tokio::spawn(proxy.start());

    let mut first = tokio::net::TcpStream::connect(address).await.unwrap();
    first
        .write_all(
            format!("CONNECT {remote_address} HTTP/1.1\r\nHost: {remote_address}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut first_head = Vec::new();
    while !first_head.ends_with(b"\r\n\r\n") {
        first_head.push(first.read_u8().await.unwrap());
    }
    first.write_all(b"PING").await.unwrap();
    let (mut first_remote, _) = remote_listener.accept().await.unwrap();
    let mut ping = [0_u8; 4];
    first_remote.read_exact(&mut ping).await.unwrap();

    let mut second = tokio::net::TcpStream::connect(address).await.unwrap();
    second
        .write_all(
            format!("CONNECT {remote_address} HTTP/1.1\r\nHost: {remote_address}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), second.read_u8())
            .await
            .is_err(),
        "a live CONNECT tunnel must retain its accepted-connection permit"
    );

    drop(first);
    drop(first_remote);
    let mut second_head = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !second_head.ends_with(b"\r\n\r\n") {
            second_head.push(second.read_u8().await.unwrap());
        }
    })
    .await
    .expect("the next queued connection must start after the tunnel closes");
    assert!(second_head.starts_with(b"HTTP/1.1 200"));

    drop(second);
    shutdown_tx.send(()).unwrap();
    proxy_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn unrecognized_connect_protocol_can_fail_closed_when_fragmented() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let remote_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_address = remote_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(build_ca())
        .with_http_connector(common::http_connector())
        .with_unrecognized_connect_tunneling(false)
        .with_graceful_shutdown(async move {
            shutdown_rx.await.unwrap_or_default();
        })
        .build()
        .unwrap();
    let proxy_task = tokio::spawn(proxy.start());
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!("CONNECT {remote_address} HTTP/1.1\r\nHost: {remote_address}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response_head = Vec::new();
    while !response_head.ends_with(b"\r\n\r\n") {
        response_head.push(client.read_u8().await.unwrap());
    }
    assert!(response_head.starts_with(b"HTTP/1.1 200"));

    client.write_all(b"P").await.unwrap();
    tokio::task::yield_now().await;
    client.write_all(b"ING").await.unwrap();
    let mut byte = [0_u8; 1];
    assert_eq!(client.read(&mut byte).await.unwrap(), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), remote_listener.accept())
            .await
            .is_err()
    );

    shutdown_tx.send(()).unwrap();
    proxy_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn connect_setup_timeout_closes_a_client_that_sends_no_protocol_prefix() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let remote_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote_address = remote_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let proxy = Proxy::builder()
        .with_listener(listener)
        .with_ca(build_ca())
        .with_http_connector(common::http_connector())
        .with_connect_setup_timeout(Duration::from_millis(50))
        .with_graceful_shutdown(async move {
            shutdown_rx.await.unwrap_or_default();
        })
        .build()
        .unwrap();
    let proxy_task = tokio::spawn(proxy.start());
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(
            format!("CONNECT {remote_address} HTTP/1.1\r\nHost: {remote_address}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut response_head = Vec::new();
    while !response_head.ends_with(b"\r\n\r\n") {
        response_head.push(client.read_u8().await.unwrap());
    }
    assert!(response_head.starts_with(b"HTTP/1.1 200"));

    let mut byte = [0_u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
            .await
            .expect("CONNECT setup must be bounded")
            .unwrap(),
        0
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), remote_listener.accept())
            .await
            .is_err()
    );

    shutdown_tx.send(()).unwrap();
    proxy_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn https_rustls() {
    let (proxy_addr, handler, stop_proxy) = common::start_proxy(
        build_ca(),
        common::rustls_http_connector(),
        common::rustls_websocket_connector(),
    )
    .await
    .unwrap();

    let (server_addr, stop_server) = common::start_https_server(build_ca()).await.unwrap();
    let client = common::build_client(&proxy_addr.to_string());

    let res = client
        .get(format!("https://localhost:{}/hello", server_addr.port()))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    assert_eq!(handler.request_counter.load(Ordering::Relaxed), 2);
    assert_eq!(handler.response_counter.load(Ordering::Relaxed), 1);

    stop_server.send(()).unwrap();
    stop_proxy.send(()).unwrap();
}

#[tokio::test]
async fn https_native_tls() {
    let (proxy_addr, handler, stop_proxy) = common::start_proxy(
        build_ca(),
        common::native_tls_http_connector(),
        common::native_tls_websocket_connector(),
    )
    .await
    .unwrap();

    let (server_addr, stop_server) = common::start_https_server(build_ca()).await.unwrap();
    let client = common::build_client(&proxy_addr.to_string());

    let res = client
        .get(format!("https://localhost:{}/hello", server_addr.port()))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    assert_eq!(handler.request_counter.load(Ordering::Relaxed), 2);
    assert_eq!(handler.response_counter.load(Ordering::Relaxed), 1);

    stop_server.send(()).unwrap();
    stop_proxy.send(()).unwrap();
}

#[tokio::test]
async fn without_connect_intercept() {
    let (proxy_addr, handler, stop_proxy) = common::start_proxy_without_connect_intercept(
        build_ca(),
        common::http_connector(),
        common::plain_websocket_connector(),
    )
    .await
    .unwrap();

    let (server_addr, stop_server) = common::start_https_server(build_ca()).await.unwrap();
    let client = common::build_client(&proxy_addr.to_string());

    let res = client
        .get(format!("https://localhost:{}/hello", server_addr.port()))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    assert_eq!(handler.request_counter.load(Ordering::Relaxed), 1);
    assert_eq!(handler.response_counter.load(Ordering::Relaxed), 0);

    stop_server.send(()).unwrap();
    stop_proxy.send(()).unwrap();
}

#[tokio::test]
async fn without_intercept_tls() {
    let (proxy_addr, handler, stop_proxy) = common::start_proxy_without_tls_intercept(
        build_ca(),
        common::http_connector(),
        common::plain_websocket_connector(),
    )
    .await
    .unwrap();

    let (server_addr, stop_server) = common::start_https_server(build_ca()).await.unwrap();
    let client = common::build_client(&proxy_addr.to_string());

    let res = client
        .get(format!("https://localhost:{}/hello", server_addr.port()))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    assert_eq!(handler.request_counter.load(Ordering::Relaxed), 1);
    assert_eq!(handler.response_counter.load(Ordering::Relaxed), 0);

    stop_server.send(()).unwrap();
    stop_proxy.send(()).unwrap();
}

#[tokio::test]
async fn decodes_response() {
    let (proxy_addr, _, stop_proxy) = common::start_proxy(
        build_ca(),
        common::native_tls_http_connector(),
        common::native_tls_websocket_connector(),
    )
    .await
    .unwrap();

    let (server_addr, stop_server) = common::start_http_server().await.unwrap();
    let client = common::build_client(&proxy_addr.to_string());

    let res = client
        .get(format!("http://{}/hello/gzip", server_addr))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    assert_eq!(res.bytes().await.unwrap(), common::HELLO_WORLD);

    stop_server.send(()).unwrap();
    stop_proxy.send(()).unwrap();
}

#[tokio::test]
async fn noop() {
    let (proxy_addr, stop_proxy) = common::start_noop_proxy(build_ca()).await.unwrap();
    let (server_addr, stop_server) = common::start_http_server().await.unwrap();
    let client = common::build_client(&proxy_addr.to_string());

    let res = client
        .get(format!("http://{}/hello", server_addr))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    assert_eq!(res.bytes().await.unwrap(), common::HELLO_WORLD);

    stop_server.send(()).unwrap();
    stop_proxy.send(()).unwrap();
}
