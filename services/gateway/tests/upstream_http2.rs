//! The inference client's HTTP/2 behaviour: an `http://` router URL is reached
//! over cleartext h2c, and a router that finishes the handshake and then stops
//! answering HTTP/2 keep-alive pings (a force-killed pod on a silent L4 mesh
//! tunnel that still carries TCP) fails an in-flight request in about the ping
//! interval plus timeout, not at the overall request timeout.

use std::time::{Duration, Instant};

use confidential_gateway::inference_client;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};

/// A cleartext HTTP/2 (h2c) router stand-in that answers one request with 200.
async fn h2c_ok_upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut connection) = h2::server::handshake(tcp).await else {
                    return;
                };
                while let Some(Ok((_request, mut respond))) = connection.accept().await {
                    let response = http::Response::builder()
                        .status(200)
                        .body(())
                        .unwrap_or_else(|_| unreachable!());
                    if let Ok(mut stream) = respond.send_response(response, false) {
                        let _ = stream.send_data(bytes::Bytes::from_static(b"{}"), true);
                    }
                }
            });
        }
    });
    format!("http://{address}")
}

/// A cleartext HTTP/2 peer that completes the handshake and then goes silent:
/// it acknowledges the client's SETTINGS so the client sends its request, then
/// never answers the request or a keep-alive ping while the TCP socket stays
/// open. This is a force-killed router pod behind the L4 mesh tunnel, which
/// still carries TCP but never sends an RST.
async fn h2c_silent_upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|_| unreachable!());
    let address = listener.local_addr().unwrap_or_else(|_| unreachable!());
    tokio::spawn(async move {
        let Ok((mut tcp, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = [0_u8; 4096];
        // The client's connection preface and SETTINGS.
        let _ = tcp.read(&mut buffer).await;
        // Our SETTINGS and an acknowledgement of the client's, so the client
        // treats the connection as established and sends its request.
        let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
        let settings_ack = [0, 0, 0, 4, 1, 0, 0, 0, 0];
        let _ = tcp.write_all(&settings).await;
        let _ = tcp.write_all(&settings_ack).await;
        // Silent: hold the socket open and never answer a PING.
        loop {
            match tcp.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    format!("http://{address}")
}

#[tokio::test]
async fn an_http_router_is_reached_over_cleartext_h2c() {
    let upstream = h2c_ok_upstream().await;
    let client =
        inference_client(Duration::from_secs(10), &upstream).unwrap_or_else(|_| unreachable!());
    let response = client
        .post(format!("{upstream}/v1/chat/completions"))
        .body("{}")
        .send()
        .await
        .unwrap_or_else(|error| unreachable!("the request reaches the h2c router: {error}"));
    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn a_silent_router_fails_an_in_flight_request_on_the_keep_alive_ping() {
    let upstream = h2c_silent_upstream().await;
    // The overall request timeout is far longer than the keep-alive ping
    // interval plus timeout, so a fast failure can only be the ping.
    let client =
        inference_client(Duration::from_secs(45), &upstream).unwrap_or_else(|_| unreachable!());
    let started = Instant::now();
    let result = client
        .post(format!("{upstream}/v1/chat/completions"))
        .body("{}")
        .send()
        .await;
    let elapsed = started.elapsed();
    let Err(error) = result else {
        unreachable!("a silent router fails the in-flight request");
    };
    assert!(
        !error.is_connect(),
        "the connection was established: {error}"
    );
    assert!(
        elapsed < Duration::from_secs(40),
        "the ping failed the request in {elapsed:?}, not at the request timeout"
    );
    assert!(
        elapsed > Duration::from_secs(5),
        "failed too early to be the keep-alive ping: {elapsed:?}"
    );
}
