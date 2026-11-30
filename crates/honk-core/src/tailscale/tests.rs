use std::sync::atomic::{AtomicUsize, Ordering};

use honk_config::parser::parse_dae_config;
use honk_outbound::proxy::ProxyRegistry;
use tempfile::tempdir;

use super::*;
use crate::control::reload::restart_required_fields;
use crate::state::StateDb;

#[tokio::test]
async fn tailscale_manager_preserves_instance_across_routing_reload() {
    let dir = tempdir().unwrap();
    let state = StateDb::open(dir.path()).unwrap();

    let cfg_v1_str = r#"
        tailscale {
            ts-home {
                control_url: 'http://127.0.0.1:9'
                hostname: 'honk-test'
            }
        }
        routing {
            fallback: ts-home
        }
    "#;
    let mut cfg_v1 = parse_dae_config(cfg_v1_str).unwrap();
    cfg_v1.ensure_builtin_nodes();

    let liveness_ticks = Arc::new(AtomicUsize::new(0));
    let liveness_counter = Arc::clone(&liveness_ticks);
    let manager = TailscaleManager::start_all_with_transport(
        &cfg_v1,
        Some(&state),
        Arc::new(move |_| {
            liveness_counter.fetch_add(1, Ordering::Relaxed);
        }),
        Arc::new(|ts| Arc::new(CoreTailscaleTransport::new(ts.detour.clone()))),
    )
    .await
    .unwrap();

    let id1 = manager.identity("ts-home").unwrap().clone();
    let handle1 = manager.get("ts-home").unwrap();
    assert!(!handle1.is_ready(), "unready before control handshake");

    let registry = ProxyRegistry::default_resolver().unwrap();
    manager.register_outbounds(&registry);
    let ts_node = cfg_v1.builtin_node("ts-home").unwrap();
    let handler = registry
        .find(honk_config::types::NodeProtocol::Tailscale)
        .unwrap();
    assert!(
        !handler
            .probeable
            .as_ref()
            .unwrap()
            .test_connectivity(&ts_node)
            .await
    );
    assert!(
        registry
            .dial(
                &ts_node,
                "100.64.0.2:80".parse().unwrap(),
                None,
                Duration::from_millis(500)
            )
            .await
            .is_err(),
        "tailscale outbound must fail closed while unready"
    );

    // Simulate a routing-only reload: `tailscales` is unchanged so restart_required_changes is empty,
    // and the process-owned TailscaleManager keeps the exact same instance handle and NodeIdentity.
    let cfg_v2_str = r#"
        tailscale {
            ts-home {
                control_url: 'http://127.0.0.1:9'
                hostname: 'honk-test'
            }
        }
        routing {
            domain(suffix: ts.net) -> ts-home
            fallback: direct
        }
    "#;
    let mut cfg_v2 = parse_dae_config(cfg_v2_str).unwrap();
    cfg_v2.ensure_builtin_nodes();
    assert!(
        restart_required_fields(&cfg_v1, &cfg_v2, &Default::default(), &Default::default())
            .is_empty()
    );

    let handle2 = manager.get("ts-home").unwrap();
    assert_eq!(
        handle1.wg_router().as_ref() as *const _,
        handle2.wg_router().as_ref() as *const _
    );

    // Reopening honk.db / restarting TailscaleManager reloads the exact persisted identity.
    manager.shutdown().await;
    drop(state);
    let reopened = StateDb::open(dir.path()).unwrap();
    let manager2 = TailscaleManager::start_all_with_transport(
        &cfg_v2,
        Some(&reopened),
        Arc::new(|_| {}),
        Arc::new(|ts| Arc::new(CoreTailscaleTransport::new(ts.detour.clone()))),
    )
    .await
    .unwrap();
    let id2 = manager2.identity("ts-home").unwrap();
    assert_eq!(&id1, id2, "persisted NodeIdentity must survive restart");
    manager2.shutdown().await;
}
