use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::stun::{decode_binding_response, encode_binding_request, encode_binding_response};
use super::*;
use crate::keys::KeyPair32;

#[test]
fn stun_rfc5389_xor_mapped_ipv4_ipv6() {
    let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let req = encode_binding_request(tx);
    assert_eq!(req.len(), 20);
    for addr in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 41641),
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)),
            51820,
        ),
    ] {
        let resp = encode_binding_response(tx, addr);
        assert_eq!(decode_binding_response(&resp, &tx), Some(addr));
    }
    let bad_tx = [9u8; 12];
    let resp = encode_binding_response(
        tx,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1234),
    );
    assert_eq!(decode_binding_response(&resp, &bad_tx), None);
}

#[test]
fn disco_promotes_direct_endpoint_and_falls_back_to_derp() {
    let peer = [0x33u8; 32];
    let direct = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 41641);
    let mut selector = PathSelector::new(Duration::from_secs(15));
    let t0 = Instant::now();
    selector.upsert_peer(peer, Some(1), vec![direct]);
    assert_eq!(selector.select_route(&peer, t0), Some(PeerRoute::Derp(1)));
    assert_eq!(selector.candidates(&peer), &[direct]);

    selector.on_pong(
        &peer,
        direct,
        Duration::from_millis(12),
        t0 + Duration::from_secs(1),
    );
    assert_eq!(
        selector.select_route(&peer, t0 + Duration::from_secs(2)),
        Some(PeerRoute::Direct(direct))
    );
    assert_eq!(selector.direct_rtt(&peer), Some(Duration::from_millis(12)));

    let t_expired = t0 + Duration::from_secs(20);
    selector.sweep_expired(t_expired);
    assert_eq!(
        selector.select_route(&peer, t_expired),
        Some(PeerRoute::Derp(1))
    );

    // Sealed Disco Ping/Pong roundtrip
    let alice = KeyPair32::generate();
    let bob = KeyPair32::generate();
    let ping = DiscoMessage::Ping {
        tx_id: [0x55; 12],
        node_key: alice.public,
    };
    let wire = seal_disco_message(&alice.private, &alice.public, &bob.public, &ping).unwrap();
    assert!(is_disco_packet(&wire));
    let (sender, decoded) = open_disco_message(&bob.private, &wire).unwrap();
    assert_eq!(sender, alice.public);
    assert_eq!(decoded, ping);
}

/// Pins the `disco` package layout: magic, sender key, 24-byte nonce, then a NaCl box over
/// `[type, version, body...]` with 16-byte IPs and big-endian ports.
#[test]
fn disco_wire_format_matches_tailscale() {
    use crypto_box::aead::Aead as _;
    let alice = KeyPair32::generate();
    let bob = KeyPair32::generate();
    let src: SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let pong = DiscoMessage::Pong {
        tx_id: [9; 12],
        src,
    };
    let wire = seal_disco_message(&alice.private, &alice.public, &bob.public, &pong).unwrap();
    assert_eq!(&wire[..6], &DISCO_MAGIC);
    assert_eq!(&wire[6..38], &alice.public);
    let plain = crypto_box::SalsaBox::new(
        &crypto_box::PublicKey::from(alice.public),
        &crypto_box::SecretKey::from(bob.private),
    )
    .decrypt(crypto_box::Nonce::from_slice(&wire[38..62]), &wire[62..])
    .unwrap();
    let mut expected = vec![0x02, 0x00];
    expected.extend_from_slice(&[9; 12]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 7]);
    expected.extend_from_slice(&41641u16.to_be_bytes());
    assert_eq!(plain, expected);

    let cmm = DiscoMessage::CallMeMaybe {
        my_endpoints: vec![src, "[2001:db8::1]:41641".parse().unwrap()],
    };
    let wire = seal_disco_message(&alice.private, &alice.public, &bob.public, &cmm).unwrap();
    assert_eq!(open_disco_message(&bob.private, &wire).unwrap().1, cmm);
    assert_eq!(disco_sender(&wire), Some(alice.public));
}

#[test]
fn call_me_maybe_endpoints_are_capped() {
    let alice = KeyPair32::generate();
    let bob = KeyPair32::generate();
    let endpoint: SocketAddr = "203.0.113.7:41641".parse().unwrap();
    let cmm = DiscoMessage::CallMeMaybe {
        my_endpoints: vec![endpoint; 100],
    };
    let wire = seal_disco_message(&alice.private, &alice.public, &bob.public, &cmm).unwrap();
    let DiscoMessage::CallMeMaybe { my_endpoints } =
        open_disco_message(&bob.private, &wire).unwrap().1
    else {
        panic!("expected CallMeMaybe");
    };
    assert_eq!(my_endpoints.len(), 64);
}
