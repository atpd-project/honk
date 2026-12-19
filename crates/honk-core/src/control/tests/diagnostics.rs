use super::support::{canonical_socks5, changed_routing_config, control_plane};
use super::*;
use honk_config::diagnostic::{DetailedDiagnostic, DiagnosticSources, SafeValue, SettingPath};
use honk_config::subscription::{DeclaringSource, Subscription};
use honk_provider::config_diagnostics::{DiagnosticBuckets, DiagnosticSnapshot};
use honk_provider::subscription::{SubscriptionAuthorizations, SubscriptionSupervisor};

fn warning(code: &'static str, line: usize) -> Vec<DetailedDiagnostic> {
    let mut diagnostic = DetailedDiagnostic::warning(
        code,
        DiagnosticSources::new(Some("/private/config.json".into())).root(),
        SettingPath::new("global").field("check_tolerance"),
        SafeValue::Redacted,
        "invalid duration; keeping the default",
    );
    diagnostic.line = Some(line);
    vec![diagnostic]
}

async fn snapshot(cp: &ControlPlane) -> DiagnosticSnapshot {
    let config = cp.config.read().await;
    cp.diagnostics.read().snapshot(&config.subscriptions)
}

async fn fixture(config: Config, buckets: DiagnosticBuckets) -> ControlPlane {
    let mut cp = control_plane(config);
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", ""),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    cp.install_startup_diagnostics(buckets).await;
    cp
}

async fn reload(cp: &ControlPlane, config: Config, diagnostics: Vec<DetailedDiagnostic>) -> bool {
    let current = cp.config.read().await;
    let mut authorizations = SubscriptionAuthorizations::new(&current.subscriptions).unwrap();
    drop(current);
    cp.apply_sighup_config(
        config,
        diagnostics,
        &DrainTracker::new(),
        &mut authorizations,
        #[cfg(feature = "native-api")]
        None,
        #[cfg(feature = "native-api")]
        None,
    )
    .await
    .unwrap()
    .accepted()
}

fn provider_config() -> (Config, DiagnosticBuckets) {
    let mut config = Config::default();
    config.ebpf_inbound_mut().nfqueue_enable = false;
    let mut buckets = DiagnosticBuckets {
        static_diagnostics: warning("static", 1),
        ..Default::default()
    };
    for (index, code) in ["first", "second"].into_iter().enumerate() {
        let provider = Subscription {
            name: code.into(),
            url: format!("http://127.0.0.1:{}/", 1080 + index),
            download_detour: "direct".into(),
            update_interval: 0,
            ..Default::default()
        };
        config.push_node(canonical_socks5(
            code,
            "127.0.0.1",
            1080 + index as u16,
            Some(provider.id),
        ));
        buckets.replace_provider(provider.id, warning(code, 1));
        config.subscriptions.push(provider);
    }
    (config, buckets)
}

async fn refresh(
    cp: &ControlPlane,
    provider: &Subscription,
    nodes: Vec<Node>,
    diagnostics: Vec<DetailedDiagnostic>,
    stale: bool,
) -> Result<bool, honk_config::error::DetailedConfigError> {
    let config = cp.config.read().await;
    let authorizations = SubscriptionAuthorizations::new(&config.subscriptions).unwrap();
    let revision = authorizations.revision(provider.id).unwrap() - u64::from(stale);
    drop(config);
    cp.merge_authorized_subscription_nodes_with_drain(
        provider.id,
        revision,
        &authorizations,
        nodes,
        diagnostics,
        &DrainTracker::new(),
    )
    .await
    .map(ReloadOutcome::accepted)
}

#[tokio::test]
async fn c14_startup_snapshot_follows_body_and_collection_admission() {
    use tokio::io::AsyncWriteExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = Subscription {
        name: "private-provider".into(),
        url: format!("http://{}/", listener.local_addr().unwrap()),
        download_detour: "direct".into(),
        update_interval: 0,
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let body = "socks5://127.0.0.1:1080#accepted\nprivate-invalid-line";
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let mut config = Config::default();
    config.ebpf_inbound_mut().nfqueue_enable = false;
    config.subscriptions.push(provider);
    let mut supervisor = SubscriptionSupervisor::prepare(&mut config, None, warning("static", 1))
        .await
        .unwrap();
    config.validate_assembled().unwrap();
    let cp = fixture(config, supervisor.take_startup_diagnostics()).await;
    let active = snapshot(&cp).await;
    assert_eq!(active.generation, 0);
    assert_eq!(active.diagnostics.len(), 2);
    assert_eq!(active.diagnostics[0].code, "static");
    assert_eq!(active.diagnostics[1].source, 1);
    assert_eq!(cp.config.read().await.node_count(), 1);
    server.await.unwrap();
    supervisor.shutdown().await.unwrap();
}

#[tokio::test]
async fn c14_reload_replaces_snapshot_at_commit() {
    let cp = fixture(
        Config::default(),
        DiagnosticBuckets {
            static_diagnostics: warning("old", 1),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(snapshot(&cp).await.diagnostics[0].code, "old");
    let config = changed_routing_config();
    assert!(reload(&cp, config, warning("new", 2)).await);
    let active = snapshot(&cp).await;
    assert_eq!(
        active.generation,
        cp.dns_controller
            .runtime_provider()
            .current_generation()
            .get()
    );
    assert_eq!(active.generation, 1);
    assert_eq!(active.diagnostics[0].code, "new");
    assert_eq!(
        cp.config.read().await.routing.rules[0].condition.domain,
        ["reload.example"]
    );
}

#[tokio::test]
async fn c14_public_reload_replaces_full_candidate_provenance() {
    let (config, buckets) = provider_config();
    let cp = fixture(config.clone(), buckets).await;
    let mut candidate = config;
    candidate.runtime_mut().check_tolerance_ms += 1;

    assert!(
        cp.reload_runtime_config(
            candidate.clone(),
            DiagnosticBuckets {
                static_diagnostics: warning("replacement", 2),
                ..Default::default()
            },
        )
        .await
    );

    assert_eq!(cp.config.read().await.as_ref(), &candidate);
    assert_eq!(
        snapshot(&cp)
            .await
            .diagnostics
            .iter()
            .map(|row| row.code)
            .collect::<Vec<_>>(),
        ["replacement"]
    );
}

#[tokio::test]
async fn c14_full_reload_preserves_provider_ownership_for_clean_refresh() {
    let (mut config, _) = provider_config();
    let provider = config.subscriptions[0].clone();
    let node = config.nodes().next().unwrap().clone();
    let cp = fixture(config.clone(), DiagnosticBuckets::default()).await;
    config.runtime_mut().check_tolerance_ms += 1;

    assert!(
        cp.reload_runtime_config(
            config,
            DiagnosticBuckets {
                providers: vec![(provider.id, warning("provider-warning", 2))],
                ..Default::default()
            },
        )
        .await
    );
    assert_eq!(snapshot(&cp).await.diagnostics[0].code, "provider-warning");

    cp.merge_subscription_nodes(provider.id, vec![node], Vec::new())
        .await;
    assert!(snapshot(&cp).await.diagnostics.is_empty());
}

#[tokio::test]
async fn c14_duplicate_provider_buckets_reject_even_an_unchanged_config() {
    let (config, buckets) = provider_config();
    let provider = config.subscriptions[0].id;
    let cp = fixture(config.clone(), buckets).await;
    let before = snapshot(&cp).await;
    let duplicate = DiagnosticBuckets {
        providers: vec![
            (provider, warning("duplicate-first", 2)),
            (provider, warning("duplicate-second", 3)),
        ],
        ..Default::default()
    };
    assert!(!cp.reload_runtime_config(config.clone(), duplicate).await);
    assert_eq!(snapshot(&cp).await, before);
    assert_eq!(cp.config.read().await.as_ref(), &config);
}

#[tokio::test]
async fn c14_public_merge_projects_unconfigured_provider_provenance() {
    let cp = fixture(Config::default(), DiagnosticBuckets::default()).await;
    let provider = Subscription::default();
    let mut diagnostics = Vec::new();
    let nodes = honk_provider::subscription::parse_subscription_content_with_diagnostics(
        &provider,
        "socks5://127.0.0.1:1080#accepted\nREMARKS=private-provider-marker",
        &mut diagnostics,
    )
    .unwrap();

    cp.merge_subscription_nodes(provider.id, nodes, diagnostics)
        .await;

    assert!(
        cp.config
            .read()
            .await
            .nodes()
            .any(|node| { node.name == "accepted" && node.subscription_id == Some(provider.id) })
    );
    let active = snapshot(&cp).await;
    assert_eq!(active.diagnostics.len(), 1);
    assert_eq!(active.sources.len(), 1);
    let diagnostic = &active.diagnostics[0];
    assert_eq!(diagnostic.code, "subscription-profile-entry");
    assert_eq!(diagnostic.setting, "entries[2]");
    assert_eq!(diagnostic.line, Some(2));
    assert_eq!(diagnostic.source, active.sources[0].id);
}

#[tokio::test]
async fn c14_sighup_retains_rebased_provider_provenance() {
    let (config, buckets) = provider_config();
    let retained_nodes = config.nodes_vec();
    let cp = fixture(config.clone(), buckets).await;
    let mut candidate = config;
    candidate.set_nodes(Vec::new());
    candidate.runtime_mut().check_tolerance_ms += 1;

    assert!(reload(&cp, candidate, warning("replacement", 2)).await);

    assert_eq!(cp.config.read().await.nodes_vec(), retained_nodes);
    assert_eq!(
        snapshot(&cp)
            .await
            .diagnostics
            .iter()
            .map(|row| row.code)
            .collect::<Vec<_>>(),
        ["replacement", "first", "second"]
    );
}

#[tokio::test]
async fn c14_network_refresh_preserves_active_provenance() {
    let mut config = changed_routing_config();
    let expected_routing = config.routing.clone();
    config.dns.client_subnet = "auto(127.0.0.1)".into();
    config.dns.resolved_client_subnet = Some("198.51.100.0/24".parse().unwrap());
    let mut cp = fixture(
        config,
        DiagnosticBuckets {
            static_diagnostics: warning("active", 1),
            ..Default::default()
        },
    )
    .await;
    assert!(cp.config.read().await.dns.resolved_client_subnet.is_some());
    let before = snapshot(&cp).await;
    let mut authorizations = SubscriptionAuthorizations::new(&[]).unwrap();

    assert!(
        cp.dispatch_control_command(
            ControlCommand::NetworkChanged,
            &DrainTracker::new(),
            &mut authorizations,
        )
        .await
    );

    let after = snapshot(&cp).await;
    assert_eq!(after.diagnostics, before.diagnostics);
    assert_eq!(after.sources, before.sources);
    assert!(after.generation > before.generation);
    assert!(cp.config.read().await.dns.resolved_client_subnet.is_none());
    assert_eq!(cp.config.read().await.routing, expected_routing);
}

#[tokio::test]
async fn c14_failed_reload_keeps_active_snapshot() {
    let cp = fixture(
        Config::default(),
        DiagnosticBuckets {
            static_diagnostics: warning("active", 1),
            ..Default::default()
        },
    )
    .await;
    let before = snapshot(&cp).await;
    assert_eq!(before.diagnostics[0].code, "active");
    let original = cp.config.read().await.clone();
    let mut config = original.as_ref().clone();
    config.log.level = "debug".into();
    assert!(
        !cp.reload_runtime_config(
            config,
            DiagnosticBuckets {
                static_diagnostics: warning("rejected", 2),
                ..Default::default()
            },
        )
        .await
    );
    assert_eq!(snapshot(&cp).await, before);
    assert_eq!(*cp.config.read().await, original);
}

#[tokio::test]
async fn c14_equal_reload_replaces_provenance_without_new_generation() {
    let cp = fixture(Config::default(), DiagnosticBuckets::default()).await;
    assert!(
        cp.reload_runtime_config(
            Config::default(),
            DiagnosticBuckets {
                static_diagnostics: warning("active", 1),
                ..Default::default()
            },
        )
        .await
    );
    let before = snapshot(&cp).await;
    let config = cp.config.read().await.as_ref().clone();
    assert!(
        cp.reload_runtime_config(
            config,
            DiagnosticBuckets {
                static_diagnostics: warning("active", 9),
                ..Default::default()
            },
        )
        .await
    );
    let after = snapshot(&cp).await;
    assert_eq!(after.generation, before.generation);
    assert_eq!(before.diagnostics[0].line, Some(1));
    assert_eq!(after.diagnostics[0].line, Some(9));
}

#[tokio::test]
async fn c14_provider_refresh_replaces_only_its_bucket() {
    let (config, buckets) = provider_config();
    let provider = config.subscriptions[0].clone();
    let cp = fixture(config, buckets).await;
    let before = snapshot(&cp).await;
    let node = canonical_socks5("new", "127.0.0.1", 1082, Some(provider.id));
    cp.merge_subscription_nodes(provider.id, vec![node.clone()], warning("replacement", 3))
        .await;
    let after = snapshot(&cp).await;
    assert_eq!(
        after
            .diagnostics
            .iter()
            .map(|row| row.code)
            .collect::<Vec<_>>(),
        ["static", "replacement", "second"]
    );
    assert_eq!(after.diagnostics[0], before.diagnostics[0]);
    assert_eq!(after.diagnostics[2], before.diagnostics[2]);
    assert!(
        cp.config
            .read()
            .await
            .nodes()
            .any(|active| active.id == node.id)
    );
}

#[tokio::test]
async fn c14_unchanged_authorized_refresh_replaces_provenance() {
    let (config, buckets) = provider_config();
    let provider = config.subscriptions[0].clone();
    let node = config.nodes().next().unwrap().clone();
    let cp = fixture(config, buckets).await;
    let before = snapshot(&cp).await;
    assert_eq!(before.diagnostics[1].line, Some(1));
    assert!(
        refresh(&cp, &provider, vec![node], warning("first", 9), false)
            .await
            .unwrap()
    );
    let after = snapshot(&cp).await;
    assert_eq!(after.generation, before.generation);
    assert_eq!(after.diagnostics[1].line, Some(9));
    assert_eq!(after.diagnostics[0], before.diagnostics[0]);
    assert_eq!(after.diagnostics[2], before.diagnostics[2]);
}

async fn provider_diagnostic(cp: &ControlPlane, id: uuid::Uuid) -> DetailedDiagnostic {
    let diagnostics = cp.diagnostics.read();
    let (_, provider) = diagnostics
        .buckets
        .providers
        .iter()
        .find(|(provider, _)| *provider == id)
        .unwrap();
    provider[0].clone()
}

#[tokio::test]
async fn c14_provider_diagnostics_follow_the_declaring_file_across_reloads() {
    let declaring = |sources: &DiagnosticSources| {
        Some(DeclaringSource(
            sources.add(Some("/private/providers.json".into()), Some(0)),
        ))
    };
    let main = DiagnosticSources::new(Some("/private/config.json".into()));
    let (mut config, buckets) = provider_config();
    config.subscriptions[0].source = Some(DeclaringSource(main.root()));
    let provider = config.subscriptions[0].clone();
    let node = config.nodes().next().unwrap().clone();
    let cp = fixture(config.clone(), buckets).await;

    assert!(
        refresh(
            &cp,
            &provider,
            vec![node.clone()],
            warning("first", 9),
            false
        )
        .await
        .unwrap()
    );
    let diagnostic = provider_diagnostic(&cp, provider.id).await;
    assert_eq!(diagnostic.source, main.root());
    assert_eq!(diagnostic.line, None);

    // Moving the declaration into an include changes the configuration.
    let moved = DiagnosticSources::new(Some("/private/config.json".into()));
    let mut candidate = config.clone();
    candidate.subscriptions[0].source = declaring(&moved);
    assert!(reload(&cp, candidate, warning("static", 2)).await);
    let included = cp.config.read().await.subscriptions[0].source.clone();
    assert_eq!(included.as_ref().unwrap().0.index(), 1);
    assert_eq!(
        provider_diagnostic(&cp, provider.id).await.source,
        included.unwrap().0
    );

    // Shifting it within that file leaves the configuration equal.
    let shifted = DiagnosticSources::new(Some("/private/config.json".into()));
    let mut candidate = cp.config.read().await.as_ref().clone();
    candidate.subscriptions[0].source = declaring(&shifted);
    let expected = candidate.subscriptions[0].source.clone().unwrap().0;
    let generation = snapshot(&cp).await.generation;
    assert!(reload(&cp, candidate, warning("static", 3)).await);
    assert_eq!(snapshot(&cp).await.generation, generation);
    assert_eq!(provider_diagnostic(&cp, provider.id).await.source, expected);

    assert!(
        refresh(&cp, &provider, vec![node], warning("first", 4), false)
            .await
            .unwrap()
    );
    let diagnostic = provider_diagnostic(&cp, provider.id).await;
    assert_eq!(diagnostic.source, expected);
    assert_eq!(diagnostic.line, None);
}

#[tokio::test]
async fn c14_rejected_refresh_keeps_nodes_and_diagnostics() {
    let (config, buckets) = provider_config();
    let provider = config.subscriptions[0].clone();
    let foreign = config.nodes().nth(1).unwrap().clone();
    let cp = fixture(config.clone(), buckets).await;
    let before = snapshot(&cp).await;
    assert_eq!(before.diagnostics[1].code, "first");
    assert!(
        refresh(&cp, &provider, vec![foreign], warning("rejected", 4), false)
            .await
            .is_err()
    );
    assert_eq!(snapshot(&cp).await, before);
    assert_eq!(cp.config.read().await.as_ref(), &config);
}

#[tokio::test]
async fn refresh_drops_nodes_another_provider_published() {
    for own in [true, false] {
        let (mut config, buckets) = provider_config();
        let first_node = config.nodes().next().unwrap().clone();
        config.set_nodes(vec![first_node.clone()]);
        let (first, second) = (config.subscriptions[0].id, config.subscriptions[1].clone());
        let mut shared = first_node;
        shared.subscription_id = Some(second.id);
        let mut nodes = vec![shared];
        let mut expected = vec![("first", Some(first))];
        if own {
            let node = canonical_socks5("own", "127.0.0.1", 1082, Some(second.id));
            nodes.push(node);
            expected.push(("own", Some(second.id)));
        }
        let cp = fixture(config, buckets).await;

        assert!(
            refresh(&cp, &second, nodes, Vec::new(), false)
                .await
                .unwrap()
        );

        let config = cp.config.read().await.clone();
        let published: Vec<_> = config
            .nodes()
            .map(|node| (node.name.as_str(), node.subscription_id))
            .collect();
        assert_eq!(published, expected);
    }
}

#[tokio::test]
async fn c14_stale_equal_refresh_keeps_nodes_and_diagnostics() {
    let (config, buckets) = provider_config();
    let provider = config.subscriptions[0].clone();
    let cp = fixture(config.clone(), buckets).await;
    let before = snapshot(&cp).await;
    assert_eq!(before.diagnostics[1].code, "first");
    assert!(
        !refresh(
            &cp,
            &provider,
            vec![config.nodes().next().unwrap().clone()],
            warning("stale", 4),
            true
        )
        .await
        .unwrap()
    );
    assert_eq!(snapshot(&cp).await, before);
    assert_eq!(cp.config.read().await.as_ref(), &config);
}

#[tokio::test]
async fn c14_empty_refresh_has_no_body_snapshot() {
    let (config, buckets) = provider_config();
    let provider = config.subscriptions[0].clone();
    let cp = fixture(config.clone(), buckets).await;
    let before = snapshot(&cp).await;
    assert_eq!(before.diagnostics[1].code, "first");
    assert!(
        refresh(&cp, &provider, Vec::new(), warning("empty", 4), false)
            .await
            .unwrap()
    );
    cp.merge_subscription_nodes(provider.id, Vec::new(), Vec::new())
        .await;
    assert_eq!(snapshot(&cp).await, before);
    assert_eq!(cp.config.read().await.as_ref(), &config);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c14_get_waits_for_a_consistent_reload_commit() {
    use futures::FutureExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    let cp = Arc::new(
        fixture(
            Config::default(),
            DiagnosticBuckets {
                static_diagnostics: warning("old", 1),
                ..Default::default()
            },
        )
        .await,
    );
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release, blocked) = std::sync::mpsc::channel();
    let notice = entered.clone();
    let _hook = cp.set_pre_dns_publication_hook(move |_| {
        notice.notify_one();
        blocked.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    let reloader = cp.clone();
    let committing = tokio::spawn(async move {
        reload(&reloader, changed_routing_config(), warning("new", 2)).await
    });
    entered.notified().await;

    let reader_polled = Arc::new(tokio::sync::Notify::new());
    let reader_pending = Arc::new(AtomicBool::new(false));
    let polled = reader_polled.clone();
    let pending = reader_pending.clone();
    let reader_cp = cp.clone();
    let snapshot_task = tokio::spawn(async move {
        let config_handle = reader_cp.config_handle();
        let read_fut = config_handle.read();
        tokio::pin!(read_fut);
        let first_poll = read_fut.as_mut().now_or_never();
        pending.store(first_poll.is_none(), Ordering::SeqCst);
        polled.notify_one();
        let cfg = match first_poll {
            Some(guard) => guard,
            None => read_fut.await,
        };
        let diag = reader_cp
            .diagnostics_handle()
            .read()
            .snapshot(&cfg.subscriptions);
        (cfg.log.effective_level().to_owned(), diag)
    });
    tokio::time::timeout(Duration::from_secs(2), reader_polled.notified())
        .await
        .unwrap();
    release.send(()).unwrap();
    assert!(committing.await.unwrap());
    assert!(reader_pending.load(Ordering::SeqCst));
    let (log_level, diag) = snapshot_task.await.unwrap();
    assert_eq!(log_level, "info");
    assert_eq!(diag.generation, 1);
    assert_eq!(diag.diagnostics[0].code, "new");
}
