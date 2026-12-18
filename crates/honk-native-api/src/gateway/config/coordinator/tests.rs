use super::validation::CandidateCheck;
use super::*;

#[test]
fn a_written_but_unconfirmed_replacement_is_not_retryable() {
    let response = write_error(WriteError::ChangedButNotDurable).into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get("retry-after").is_none());
}

#[test]
fn store_refusals_keep_the_write_stage_and_name_the_reason() {
    for (error, reason) in [
        (WriteError::UnsafePath, "unsafe_path"),
        (WriteError::SecretSource, "listener_secret_source"),
        (WriteError::SecretContent, "listener_secret_in_content"),
    ] {
        let error = write_error(error);
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(
            error.into_details(),
            Some(json!({"stage":"write","reason":reason}))
        );
    }
}

#[test]
fn source_and_management_admission_share_disabled_and_unavailable_priority() {
    for config_write in [false, true] {
        let mut config = Config::default();
        config.experimental.native_api.config_write = config_write;
        config.experimental.native_api.secret = "listener-token".into();
        let owner = crate::gateway::observation::NativeObservation::new(&config);
        let service = &owner.configuration;
        let reason = if config_write {
            WriteRefusal::ConfigurationUnavailable
        } else {
            WriteRefusal::WritesDisabled
        };
        assert_eq!(service.write_refusal(), Some(reason));
        assert_eq!(
            service.manage_admission().unwrap_err().into_details(),
            Some(json!({"reason":reason.as_str()}))
        );
    }
}

fn source_tree() -> (tempfile::TempDir, PathBuf, LoadedConfig) {
    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.json");
    std::fs::write(
        &entry,
        serde_json::to_string_pretty(&json!({
            "include": ["auth.json"],
            "inbounds": [{"type": "ebpf", "tag": "ebpf-in", "nfqueue_enable": false}],
            "route": {"final": "direct"}
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        directory.path().join("auth.json"),
        serde_json::to_string_pretty(&json!({
            "experimental": {
                "native_api": {
                    "enabled": true,
                    "config_write": true,
                    "secret": "listener-token"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = Config::from_json_file_with_sources(
        &entry,
        &HashMap::new(),
        SourceLimits::DEFAULT,
        &mut Vec::new(),
    )
    .unwrap();
    (directory, entry, loaded)
}

#[test]
fn source_and_management_admission_agree_when_the_receiver_is_closed() {
    let (_directory, _entry, loaded) = source_tree();
    let owner = crate::gateway::observation::NativeObservation::new(&loaded.config);
    let service = &owner.configuration;
    let update = SourceUpdate {
        sources: loaded.sources,
        dependencies: vec![],
        geo_sources: None,
    };
    service
        .sources
        .accept(service.sources.prepare_accept(&update), 0);
    let (sender, receiver) = mpsc::channel(1);
    *service.sender.lock() = Some(sender);
    drop(receiver);
    assert_eq!(
        service.write_refusal(),
        Some(WriteRefusal::ConfigurationUnavailable)
    );
    assert_eq!(
        service.manage_admission().unwrap_err().into_details(),
        Some(json!({"reason":"configuration_unavailable"}))
    );
}

#[test]
fn candidate_secret_refusals_precede_listener_settings_changes() {
    let (directory, entry, loaded) = source_tree();
    let owner = crate::gateway::observation::NativeObservation::new(&loaded.config);
    let update = SourceUpdate {
        sources: loaded.sources.clone(),
        dependencies: vec![],
        geo_sources: None,
    };
    owner
        .configuration
        .sources
        .accept(owner.configuration.sources.prepare_accept(&update), 0);
    let accepted = owner.configuration.sources.accepted.read().clone().unwrap();
    let check = CandidateCheck {
        store: SourceStore::File(entry.clone().into()),
        secrets: ListenerSecrets::from_config(&loaded.config),
        active: Arc::new(loaded.config),
        log_files: LogFiles::default(),
        startup_downgrades: Default::default(),
        data_dir: directory.path().to_path_buf(),
        deferred: vec![],
    };
    for (extra, drift, reason) in [
        (
            json!({"experimental": {"native_api": {"record_logs": false, "secret": "listener-token"}}}),
            false,
            "listener_secret_source",
        ),
        (
            json!({"experimental": {"native_api": {"record_logs": false}}, "_note": "listener-token"}),
            false,
            "listener_secret_in_content",
        ),
        (
            json!({"experimental": {"native_api": {"record_logs": false}}}),
            true,
            "credential_sources_changed",
        ),
        (
            json!({"experimental": {"native_api": {"record_logs": false}}}),
            false,
            "listener_settings_changed",
        ),
    ] {
        let mut main_val: Value = serde_json::from_str(&update.sources[0].content).unwrap();
        main_val
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let content = serde_json::to_string_pretty(&main_val).unwrap();
        let mut overlay = HashMap::from([(entry.clone(), Arc::<str>::from(content.as_str()))]);
        if drift {
            let auth = &update.sources[1];
            overlay.insert(auth.path.clone(), Arc::from(format!("{}\n", auth.content)));
        }
        let candidate = Config::from_json_file_with_sources(
            &entry,
            &overlay,
            SourceLimits::DEFAULT,
            &mut Vec::new(),
        )
        .unwrap();
        let error = check
            .validate(
                candidate,
                &mut Vec::new(),
                Some((&accepted, &entry, &content)),
                None,
                None,
            )
            .err()
            .unwrap();
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(error.into_details(), Some(json!({"reason":reason})));
    }
}

#[test]
fn db_import_secret_copy_keeps_its_status_details_and_reason() {
    let (directory, entry, _) = source_tree();
    let state = directory.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let mut main: Value = serde_json::from_str(&std::fs::read_to_string(&entry).unwrap()).unwrap();
    main["inbounds"][0]["data_dir"] = json!(state.display().to_string());
    std::fs::write(&entry, serde_json::to_string_pretty(&main).unwrap()).unwrap();
    let mut startup =
        super::super::super::store::DatabaseStartup::open(&entry, &state, &mut Vec::new()).unwrap();
    startup.record().unwrap();
    let mut main: Value = serde_json::from_str(&std::fs::read_to_string(&entry).unwrap()).unwrap();
    main["_note"] = json!("listener-token");
    std::fs::write(&entry, serde_json::to_string_pretty(&main).unwrap()).unwrap();
    let error = revisions::read_import(&startup.store, &mut Vec::new())
        .err()
        .unwrap();
    assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error.error.code.as_str(), "unsupported_value");
    assert_eq!(
        error.into_details(),
        Some(
            json!({"resource":"/x-honk/config/import", "check":"secret_copy", "reason":"listener_secret_in_content"})
        )
    );
    assert_eq!(startup.store.head(), Ok(Some(1)));
}

#[test]
fn overflowing_details_keep_only_the_error_rows() {
    let warning =
        json!({"level": "warning", "code": "legacy-config-warning", "message": "w".repeat(256)});
    let error = json!({"level": "error", "code": "invalid-structured-config"});
    let mut rows = vec![warning; 32];
    rows.insert(7, error.clone());
    let mut details = json!({"committed": false, "diagnostics": rows});
    keep_error_rows_when_details_overflow(Some(&mut details));
    assert_eq!(details["diagnostics"], json!([error]));
    assert_eq!(details["committed"], false);
}

#[test]
fn details_that_fit_keep_their_warnings() {
    let rows = json!([
        {"level": "warning", "code": "legacy-config-warning"},
        {"level": "error", "code": "invalid-structured-config"}
    ]);
    let mut details = json!({"diagnostics": &rows});
    keep_error_rows_when_details_overflow(Some(&mut details));
    assert_eq!(details["diagnostics"], rows);
}
