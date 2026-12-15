use ace_id::http::default_http_client;
use ace_id::redirect::validate_resolved_ips;
use ace_id::{fetch_discovery, normalize_issuer, JwksCache, RetryPolicy};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn blocks_http_302_redirect_to_cloud_metadata() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let client = default_http_client();
    let issuer = format!("http://127.0.0.1:{}", addr.port());
    let res = fetch_discovery(
        &issuer,
        Duration::from_secs(5),
        RetryPolicy {
            max_retries: 0,
            ..RetryPolicy::default()
        },
        &client,
    )
    .await;
    assert!(
        res.is_err(),
        "HTTP 302 redirect to metadata endpoint must be rejected"
    );
    let _ = server_task.await;
}

#[test]
fn blocks_dns_rebinding_and_obfuscated_ssrf_hosts() {
    let pub_ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert!(validate_resolved_ips("id.example.com", &[pub_ip]).is_ok());

    let local_ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    assert!(validate_resolved_ips("localhost", &local_ips).is_ok());

    for bad in [
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "::1",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fe80::1",
    ] {
        let ip: IpAddr = bad.parse().unwrap();
        assert!(
            validate_resolved_ips("rebind.example.com", &[ip]).is_err(),
            "expected rejection for rebound IP {bad}"
        );
    }

    for bad_host in [
        "https://0177.0.0.1",
        "https://2130706433",
        "https://0x7f000001",
        "https://0xa9fea9fe",
        "https://169.254.43518",
        "https://metadata.google.internal.",
        "https://[64:ff9b::a9fe:a9fe]",
        "https://[fe80::1%25eth0]",
        "https://169\u{3002}254\u{3002}169\u{3002}254",
    ] {
        assert!(
            normalize_issuer(bad_host).is_err(),
            "expected issuer rejection for {bad_host}"
        );
    }

    // Ensure JwksCache also constructs with the hardened client cleanly
    let _cache = JwksCache::new(Duration::from_secs(5), default_http_client());
}
