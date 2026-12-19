use super::*;

#[tokio::test]
async fn android_profile_rejects_public_reload_before_publication() {
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    config.ebpf_inbound_mut().nfqueue_enable = false;
    config.routing.default_outbound = "direct".into();
    let mut backend = honk_ebpf_runtime::ebpf::mock::MockEbpfBackend::new();
    backend.android_config_profile = true;
    let plane = ControlPlane::new(
        config.clone(),
        Box::new(backend),
        Router::from_config(&config.routing).unwrap(),
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
        DnsResolver::new(&config.dns).unwrap(),
        udp_test_forwarder(),
    )
    .unwrap();
    let accepted = plane.config_handle().read().await.clone();
    let plan = Arc::clone(&plane.active_routing_plan.read().plan);
    let mut candidate = config;
    candidate.routing.default_mark = 0x42;
    assert!(
        !plane
            .reload_runtime_config(candidate, Default::default())
            .await
    );
    assert_eq!(
        plane.config_handle().read().await.as_ref(),
        accepted.as_ref()
    );
    assert!(Arc::ptr_eq(&plane.active_routing_plan.read().plan, &plan));
}
