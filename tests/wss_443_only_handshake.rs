// Modified by IversenTek, 2026-12-01. Original work: RustDesk, AGPL-3.0.
// Changes: Add integration test verifying WSS:443 /ws/id and /ws/relay handshake.
use futures::{SinkExt, StreamExt};
use hbb_common::{
    config::{
        self, keys, Config, Config2, ID_WSS_ENDPOINT, OVERWRITE_SETTINGS, RELAY_WSS_ENDPOINT,
        RENDEZVOUS_PORT, RENDEZVOUS_SERVER, RS_PUB_KEY,
    },
    protobuf::Message as _,
    rendezvous_proto::{
        register_pk_response, RegisterPk, RegisterPkResponse, RendezvousMessage, RequestRelay,
    },
    socket_client,
    tcp::{is_blocked_wan_raw_port, DynTcpStream, FramedStream},
    tls::{upsert_tls_cache, TlsType},
    websocket::{check_ws, normalize_relay_endpoint, to_wss_443_endpoint},
    Stream,
};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::{rustls, TlsAcceptor};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

const TEST_TIMEOUT_MS: u64 = 5_000;

fn mock_cloudflare_tls_acceptor() -> TlsAcceptor {
    let cert = CertificateDer::from_pem_slice(include_bytes!("data/websocket-cert.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("data/websocket-key.pem")).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

#[test]
fn offline_empty_dir_auto_populates_iversentek_server_and_key() {
    config::restore_iversentek_settings();
    let tmp_dir = std::env::temp_dir().join(format!(
        "iversentek_wss443_offline_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::env::set_var("IVERSENTEK_CONFIG_DIR", &tmp_dir);

    Config::reload_from_disk();

    assert_eq!(
        Config::get_rendezvous_server(),
        format!("{}:{}", RENDEZVOUS_SERVER, RENDEZVOUS_PORT)
    );
    assert_eq!(Config::get_option("custom-rendezvous-server"), RENDEZVOUS_SERVER);
    assert_eq!(Config::get_option(keys::OPTION_RELAY_SERVER), RENDEZVOUS_SERVER);
    assert_eq!(Config::get_option("key"), RS_PUB_KEY);
    assert!(config::use_ws());
    assert!(!config::allow_insecure_tls_fallback());

    // Verify canonical port-443 WSS path endpoints
    assert_eq!(check_ws("support.iversentek.us"), ID_WSS_ENDPOINT);
    assert_eq!(check_ws("support.iversentek.us:21116"), ID_WSS_ENDPOINT);
    assert_eq!(check_ws("support.iversentek.us:21117"), RELAY_WSS_ENDPOINT);
    assert_eq!(to_wss_443_endpoint("support.iversentek.us", false), ID_WSS_ENDPOINT);
    assert_eq!(to_wss_443_endpoint("support.iversentek.us", true), RELAY_WSS_ENDPOINT);
    assert_eq!(
        normalize_relay_endpoint("127.0.0.1:21117", "support.iversentek.us:21116"),
        RELAY_WSS_ENDPOINT
    );

    let cfg2_file = Config2::file();
    assert!(cfg2_file.exists(), "Config2 TOML file must be created offline");
    let raw_toml = std::fs::read_to_string(&cfg2_file).unwrap();
    assert!(raw_toml.contains(RENDEZVOUS_SERVER));
    assert!(raw_toml.contains(RS_PUB_KEY));

    std::env::remove_var("IVERSENTEK_CONFIG_DIR");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Config::reload_from_disk();
}

#[tokio::test]
async fn wss_443_handshake_succeeds_while_raw_ports_21115_to_21119_are_blocked() {
    config::restore_iversentek_settings();

    // 1. Verify WAN raw ports 21115-21119 are blocked by policy before emitting packets.
    for raw_port in 21115..=21119 {
        let wan_addr: SocketAddr = format!("198.51.100.42:{}", raw_port).parse().unwrap();
        assert!(
            is_blocked_wan_raw_port(&wan_addr),
            "WAN port {} must be blocked by WSS-443 policy",
            raw_port
        );
        let raw_tcp_res = FramedStream::new(wan_addr, None, 250).await;
        assert!(
            raw_tcp_res.is_err(),
            "FramedStream::new to WAN port {} must fail immediately",
            raw_port
        );
        let raw_udp_res =
            socket_client::new_direct_udp_for(&format!("support.iversentek.us:{}", raw_port)).await;
        assert!(
            raw_udp_res.is_err(),
            "Raw WAN UDP on port {} must be rejected",
            raw_port
        );
    }

    // 2. Start a mock Cloudflare/Nginx TLS edge listener handling ONLY `/ws/id` and `/ws/relay`
    //    while all raw ports 21115-21119 remain closed/blocked.
    let edge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_addr = edge_listener.local_addr().unwrap();
    let acceptor = mock_cloudflare_tls_acceptor();

    // Allow self-signed test cert ONLY inside this isolated local mock test
    OVERWRITE_SETTINGS
        .write()
        .unwrap()
        .insert(keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK.into(), "Y".into());
    let ws_id_url = format!("wss://{}/ws/id", edge_addr);
    let ws_relay_url = format!("wss://{}/ws/relay", edge_addr);
    upsert_tls_cache(&ws_id_url, TlsType::Rustls, true);
    upsert_tls_cache(&ws_relay_url, TlsType::Rustls, true);

    let edge_task = tokio::spawn(async move {
        // Connection 1: /ws/id (hbbs rendezvous over WSS)
        let (tcp1, _) = edge_listener.accept().await.unwrap();
        let tls1 = DynTcpStream(Box::new(acceptor.accept(tcp1).await.unwrap()));
        let mut ws_id = tokio_tungstenite::accept_hdr_async(
            tls1,
            |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                assert_eq!(req.uri().path(), "/ws/id");
                Ok(resp)
            },
        )
        .await
        .unwrap();

        let frame = ws_id.next().await.unwrap().unwrap();
        let msg = RendezvousMessage::parse_from_bytes(&frame.into_data()).unwrap();
        assert!(msg.has_register_pk());
        assert_eq!(msg.register_pk().id, "901234567");

        let mut reply = RendezvousMessage::new();
        let mut rpr = RegisterPkResponse::new();
        rpr.result = register_pk_response::Result::OK.into();
        rpr.keep_alive = 30;
        reply.set_register_pk_response(rpr);
        ws_id
            .send(reply.write_to_bytes().unwrap().into())
            .await
            .unwrap();

        // Connection 2: /ws/relay (hbbr relay over WSS)
        let (tcp2, _) = edge_listener.accept().await.unwrap();
        let tls2 = DynTcpStream(Box::new(acceptor.accept(tcp2).await.unwrap()));
        let mut ws_relay = tokio_tungstenite::accept_hdr_async(
            tls2,
            |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
                assert_eq!(req.uri().path(), "/ws/relay");
                Ok(resp)
            },
        )
        .await
        .unwrap();

        let relay_frame = ws_relay.next().await.unwrap().unwrap();
        let relay_msg = RendezvousMessage::parse_from_bytes(&relay_frame.into_data()).unwrap();
        assert!(relay_msg.has_request_relay());
        assert_eq!(relay_msg.request_relay().licence_key, RS_PUB_KEY);

        ws_relay
            .send(b"iversentek-wss-relay-session-ok".to_vec().into())
            .await
            .unwrap();
        ws_relay.close(None).await.unwrap();
        ws_id.close(None).await.unwrap();
    });

    // 3. Connect client over WSS to /ws/id and verify RegisterPk handshake
    let mut id_stream = socket_client::connect_tcp(ws_id_url, TEST_TIMEOUT_MS)
        .await
        .expect("WSS /ws/id handshake failed");
    assert!(matches!(id_stream, Stream::WebSocket(_)));

    let mut reg_msg = RendezvousMessage::new();
    reg_msg.set_register_pk(RegisterPk {
        id: "901234567".into(),
        uuid: b"test-uuid".to_vec().into(),
        pk: vec![0x11; 32].into(),
        ..Default::default()
    });
    id_stream.send(&reg_msg).await.unwrap();
    let id_resp_bytes = id_stream
        .next_timeout(TEST_TIMEOUT_MS)
        .await
        .unwrap()
        .unwrap();
    let id_resp = RendezvousMessage::parse_from_bytes(&id_resp_bytes).unwrap();
    assert_eq!(
        id_resp.register_pk_response().result.enum_value(),
        Ok(register_pk_response::Result::OK)
    );

    // 4. Connect client over WSS to /ws/relay and verify RequestRelay + relay stream frame
    let mut relay_stream = socket_client::connect_tcp(ws_relay_url, TEST_TIMEOUT_MS)
        .await
        .expect("WSS /ws/relay handshake failed");
    assert!(matches!(relay_stream, Stream::WebSocket(_)));

    let mut req_relay = RendezvousMessage::new();
    req_relay.set_request_relay(RequestRelay {
        id: "901234567".into(),
        uuid: "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12".into(),
        licence_key: RS_PUB_KEY.into(),
        ..Default::default()
    });
    relay_stream.send(&req_relay).await.unwrap();
    let payload = relay_stream
        .next_timeout(TEST_TIMEOUT_MS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload[..], b"iversentek-wss-relay-session-ok");

    timeout(Duration::from_millis(TEST_TIMEOUT_MS), edge_task)
        .await
        .unwrap()
        .unwrap();

    config::restore_iversentek_settings();
}
