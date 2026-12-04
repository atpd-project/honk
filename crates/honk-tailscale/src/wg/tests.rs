use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};
use gotatun::noise::{Tunn as GotatunTunn, TunnResult as GotatunResult};
use gotatun::packet::Packet as GotatunPacket;
use gotatun::x25519::{PublicKey as GotaPub, StaticSecret as GotaSec};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::keys::NodeIdentity;

use super::noise::IndexTable;
use super::packet::{
    HANDSHAKE_RETRY_MASK, WG_COOKIE_LEN, WG_HYBRID_INIT_LEN, WG_HYBRID_RESP_LEN, WG_INIT_LEN,
    WG_RESP_LEN,
};
use super::rate_limiter::RateLimiter;
use super::timers::{TunnResult, WgPeerTunn};
use super::{UdpAdmission, WgInboundAction, WgRouter, WireGuardError, is_handshake_retry};
use crate::control::PeerInfo;

fn make_peer_tunn_pair(hybrid_a: bool, hybrid_b: bool) -> (WgPeerTunn, WgPeerTunn, RateLimiter) {
    let id_a = NodeIdentity::generate();
    let id_b = NodeIdentity::generate();
    let idx = IndexTable::from_os_rng();
    let tunn_a = WgPeerTunn::new(
        StaticSecret::from(id_a.node.private),
        PublicKey::from(id_b.node.public),
        None,
        None,
        idx.clone(),
        hybrid_a,
    );
    let tunn_b = WgPeerTunn::new(
        StaticSecret::from(id_b.node.private),
        PublicKey::from(id_a.node.public),
        None,
        None,
        idx,
        hybrid_b,
    );
    let limiter_b = RateLimiter::new(&id_b.node.public, 2);
    (tunn_a, tunn_b, limiter_b)
}

#[test]
fn hybrid_pqc_handshake_roundtrip_and_retry_flags() {
    let (mut a, mut b, limiter_b) = make_peer_tunn_pair(true, true);
    let src: SocketAddr = "203.0.113.10:41641".parse().unwrap();

    // Initial handshake initiation: 1348 bytes, retry flag clear.
    let init = a.format_handshake_initiation(false).expect("hybrid init");
    assert_eq!(init.len(), WG_HYBRID_INIT_LEN);
    assert!(!is_handshake_retry(&init));
    assert!(matches!(limiter_b.verify_packet(src, &init), Ok(())));

    // Retry initiation: 1348 bytes, retry bit 31 set, mac1 still passes.
    let retry_init = a.format_handshake_initiation(true).expect("hybrid retry");
    assert_eq!(retry_init.len(), WG_HYBRID_INIT_LEN);
    assert!(is_handshake_retry(&retry_init));
    assert_ne!(
        u32::from_le_bytes(retry_init[0..4].try_into().unwrap()) & HANDSHAKE_RETRY_MASK,
        0
    );
    assert!(matches!(limiter_b.verify_packet(src, &retry_init), Ok(())));

    // Responder receives retried hybrid init -> mirrors retry flag onto 1196-byte hybrid response.
    let resp = match b.handle_incoming_packet(&retry_init) {
        TunnResult::WriteToNetwork(r) => r,
        other => panic!("expected response, got {other:?}"),
    };
    assert_eq!(resp.len(), WG_HYBRID_RESP_LEN);
    assert!(is_handshake_retry(&resp));

    // Initiator consumes hybrid response -> emits encrypted keepalive, establishing bidirectional traffic.
    let ka = match a.handle_incoming_packet(&resp) {
        TunnResult::WriteToNetwork(k) => k,
        other => panic!("expected keepalive, got {other:?}"),
    };
    assert!(matches!(
        b.handle_incoming_packet(&ka),
        TunnResult::WriteToTunnel(plain) if plain.is_empty()
    ));

    let wire_ab = a
        .handle_outgoing_packet(Bytes::from_static(b"hello-hybrid-pq"))
        .expect("encrypted data");
    assert!(matches!(
        b.handle_incoming_packet(&wire_ab),
        TunnResult::WriteToTunnel(plain) if plain.as_ref() == b"hello-hybrid-pq"
    ));

    // Replay check must reject duplicate data counter.
    assert!(matches!(
        b.handle_incoming_packet(&wire_ab),
        TunnResult::Err(WireGuardError::InvalidCounter)
    ));

    let wire_ba = b
        .handle_outgoing_packet(Bytes::from_static(b"ack-hybrid-pq"))
        .expect("encrypted reply");
    assert!(matches!(
        a.handle_incoming_packet(&wire_ba),
        TunnResult::WriteToTunnel(plain) if plain.as_ref() == b"ack-hybrid-pq"
    ));
}

#[test]
fn hybrid_and_classical_variants_do_not_cross_accept() {
    let (mut hybrid_a, mut classic_b, _) = make_peer_tunn_pair(true, false);
    let init = hybrid_a.format_handshake_initiation(false).unwrap();
    assert_eq!(init.len(), WG_HYBRID_INIT_LEN);
    assert!(matches!(
        classic_b.handle_incoming_packet(&init),
        TunnResult::Err(WireGuardError::WrongProtocolVariant)
    ));

    // Tampered KEM ciphertext fails AEAD authentication on initiator.
    let (mut a, mut b, _) = make_peer_tunn_pair(true, true);
    let init = a.format_handshake_initiation(false).unwrap();
    let mut resp = match b.handle_incoming_packet(&init) {
        TunnResult::WriteToNetwork(r) => r.to_vec(),
        other => panic!("expected response, got {other:?}"),
    };
    resp[100] ^= 0xff;
    assert!(matches!(
        a.handle_incoming_packet(&resp),
        TunnResult::Err(WireGuardError::InvalidAeadTag)
    ));
}

#[test]
fn rate_limiter_cookie_roundtrip_works_with_hybrid_handshakes() {
    let (mut a, mut b, limiter_b) = make_peer_tunn_pair(true, true);
    let src: SocketAddr = "198.51.100.42:51820".parse().unwrap();

    // Limit is 2; 3rd handshake must trigger a 64-byte cookie reply.
    let init1 = a.format_handshake_initiation(false).unwrap();
    assert!(limiter_b.verify_packet(src, &init1).is_ok());
    let init2 = a.format_handshake_initiation(true).unwrap();
    assert!(limiter_b.verify_packet(src, &init2).is_ok());
    let init3 = a.format_handshake_initiation(true).unwrap();
    let cookie_reply = match limiter_b.verify_packet(src, &init3) {
        Err(Some(reply)) => reply,
        other => panic!("expected cookie reply, got {other:?}"),
    };
    assert_eq!(cookie_reply.len(), WG_COOKIE_LEN);

    assert!(matches!(
        a.handle_incoming_packet(&cookie_reply),
        TunnResult::Done
    ));
    let init_with_mac2 = a.format_handshake_initiation(true).unwrap();
    assert_eq!(init_with_mac2.len(), WG_HYBRID_INIT_LEN);
    assert!(limiter_b.verify_packet(src, &init_with_mac2).is_ok());
    assert!(matches!(
        b.handle_incoming_packet(&init_with_mac2),
        TunnResult::WriteToNetwork(_)
    ));
}

#[test]
fn classical_wireguard_interoperates_bidirectionally_with_gotatun() {
    let id_honk = NodeIdentity::generate();
    let id_gota = NodeIdentity::generate();

    let mut honk = WgPeerTunn::new(
        StaticSecret::from(id_honk.node.private),
        PublicKey::from(id_gota.node.public),
        None,
        None,
        IndexTable::from_os_rng(),
        false,
    );
    let mut gota = GotatunTunn::new(
        GotaSec::from(id_gota.node.private),
        GotaPub::from(id_honk.node.public),
        None,
        None,
        gotatun::noise::index_table::IndexTable::from_os_rng(),
        std::sync::Arc::new(gotatun::noise::rate_limiter::RateLimiter::new(
            &GotaPub::from(id_gota.node.public),
            100,
        )),
    );

    // Direction 1: honk initiates -> gotatun responds -> bidirectional transport.
    let init = honk.format_handshake_initiation(false).unwrap();
    assert_eq!(init.len(), WG_INIT_LEN);
    let resp = match gota.handle_incoming_packet(
        GotatunPacket::from_bytes(BytesMut::from(init.as_ref()))
            .try_into_wg()
            .unwrap(),
    ) {
        GotatunResult::WriteToNetwork(p) => {
            let raw: GotatunPacket = p.into();
            Bytes::copy_from_slice(&raw)
        }
        other => panic!("unexpected gotatun result: {other:?}"),
    };
    assert_eq!(resp.len(), WG_RESP_LEN);

    let ka = match honk.handle_incoming_packet(&resp) {
        TunnResult::WriteToNetwork(p) => p,
        other => panic!("expected keepalive, got {other:?}"),
    };
    let ka_res = gota.handle_incoming_packet(
        GotatunPacket::from_bytes(BytesMut::from(ka.as_ref()))
            .try_into_wg()
            .unwrap(),
    );
    assert!(matches!(ka_res, GotatunResult::WriteToTunnel(b) if b.is_empty()));

    let msg_to_gota = honk
        .handle_outgoing_packet(Bytes::from_static(b"honk->gotatun-payload"))
        .unwrap();
    let rx_on_gota = gota.handle_incoming_packet(
        GotatunPacket::from_bytes(BytesMut::from(msg_to_gota.as_ref()))
            .try_into_wg()
            .unwrap(),
    );
    assert!(
        matches!(rx_on_gota, GotatunResult::WriteToTunnel(p) if p.as_ref() == b"honk->gotatun-payload")
    );

    let msg_to_honk = gota
        .handle_outgoing_packet(
            GotatunPacket::from_bytes(BytesMut::from(&b"gotatun->honk-payload"[..])),
            None,
        )
        .unwrap();
    let raw_to_honk: GotatunPacket = msg_to_honk.into();
    assert!(matches!(
        honk.handle_incoming_packet(&raw_to_honk),
        TunnResult::WriteToTunnel(p) if p.as_ref() == b"gotatun->honk-payload"
    ));

    // Direction 2: gotatun initiates -> honk responds.
    let g_init_pkt: GotatunPacket = gota.format_handshake_initiation(true).unwrap().into();
    let h_resp = match honk.handle_incoming_packet(&g_init_pkt) {
        TunnResult::WriteToNetwork(p) => p,
        other => panic!("expected response from honk, got {other:?}"),
    };
    let g_ka: GotatunPacket = match gota.handle_incoming_packet(
        GotatunPacket::from_bytes(BytesMut::from(h_resp.as_ref()))
            .try_into_wg()
            .unwrap(),
    ) {
        GotatunResult::WriteToNetwork(p) => p.into(),
        other => panic!("expected keepalive from gotatun, got {other:?}"),
    };
    assert!(matches!(
        honk.handle_incoming_packet(&g_ka),
        TunnResult::WriteToTunnel(b) if b.is_empty()
    ));
}

#[test]
fn wg_router_supports_hybrid_peers_and_hot_variant_switch() {
    let id_a = NodeIdentity::generate();
    let id_b = NodeIdentity::generate();
    let wg_a = WgRouter::new(id_a.node.private, 1280);
    let wg_b = WgRouter::new(id_b.node.private, 1280);

    let peer_for = |id: u64, key: [u8; 32], ip: &str, hybrid: bool| PeerInfo {
        id,
        node_key: key,
        disco_key: None,
        name: format!("{id}.ts.net."),
        addresses: vec![ip.parse().unwrap()],
        allowed_ips: vec![ip.parse().unwrap()],
        endpoints: Vec::new(),
        home_derp: Some(1),
        online: true,
        hybrid,
    };

    wg_a.sync_peers(&[peer_for(2, id_b.node.public, "100.64.0.2/32", true)]);
    wg_b.sync_peers(&[peer_for(1, id_a.node.public, "100.64.0.1/32", true)]);

    let l3 = crate::netstack::udp::UdpFrameCodec::encode(
        "100.64.0.1".parse().unwrap(),
        1000,
        "100.64.0.2:53".parse().unwrap(),
        1280,
        b"pq",
    )
    .unwrap();
    let init = wg_a.encapsulate_batch(&[l3]).remove(0).1;
    assert_eq!(init.len(), WG_HYBRID_INIT_LEN);
    let src: SocketAddr = "198.51.100.1:41641".parse().unwrap();
    assert!(matches!(wg_b.admit_udp(src, &init), UdpAdmission::Accept));

    let resp = match wg_b.decapsulate_incoming(None, &init).remove(0) {
        WgInboundAction::ReplyToPeer { packet, .. } => packet,
        other => panic!("expected response, got {other:?}"),
    };
    assert_eq!(resp.len(), WG_HYBRID_RESP_LEN);

    let actions = wg_a.decapsulate_incoming(Some(id_b.node.public), &resp);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, WgInboundAction::ReplyToPeer { .. }))
    );

    // Downgrade peer flag via sync_peers without panicking.
    wg_a.sync_peers(&[peer_for(2, id_b.node.public, "100.64.0.2/32", false)]);
}
