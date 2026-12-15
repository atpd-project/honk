use super::*;

#[tokio::test]
async fn validation_is_offline_readonly_and_distinguishes_syntax_from_full_admission() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut candidate_val: Value = serde_json::from_str(&fixture.originals["main.json"]).unwrap();
    candidate_val["subscriptions"] = json!([{
        "name": "private",
        "url": format!("http://{}/private-candidate-token", listener.local_addr().unwrap())
    }]);
    let candidate = serde_json::to_string_pretty(&candidate_val).unwrap();
    let before = fixture.get(CONFIG).await;
    let before_disk = disk(fixture.directory.path());
    for (mode, content, valid) in [
        ("syntax", candidate.as_str(), true),
        // Full admission of a subscription that was never fetched passes with a
        // warning and, above all, without fetching it.
        ("full", candidate.as_str(), true),
        ("full", fixture.originals["main.json"].as_str(), true),
        ("syntax", "{\"route\": ", false),
    ] {
        let result = ok(fixture.validate(mode, content).send().await.unwrap()).await;
        assert_eq!(result["valid"], valid);
        assert_eq!(result["generation_id"], before["generation_id"]);
        chrono::DateTime::parse_from_rfc3339(result["validated_at"].as_str().unwrap()).unwrap();
        if !valid {
            diagnostics(
                &result["diagnostics"],
                "candidate",
                "private-candidate-token",
            );
        } else if mode == "full" && content == candidate.as_str() {
            let rows = result["diagnostics"].as_array().unwrap();
            let notice = rows
                .iter()
                .find(|row| row["code"] == "subscription-not-fetched")
                .unwrap();
            assert_eq!(notice["level"], "warning");
            assert!(!result.to_string().contains("private-candidate-token"));
        }
        assert_eq!(disk(fixture.directory.path()), before_disk);
        assert_eq!(fixture.get(CONFIG).await, before);
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!fixture.path("state").exists());
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn full_validation_applies_include_overrides_before_semantic_admission() {
    let fixture = Fixture::new_custom(Access::Admin, false, |_, sources| {
        sources.insert(
            "editable.json",
            r#"{"global":{"nfqueue_enable":false}}"#.into(),
        );
    })
    .await;
    let candidate = fixture.originals["main.json"].replace(
        "\"nfqueue_enable\": false",
        "\"nfqueue_enable\": \"invalid\"",
    );
    let syntax = ok(fixture.validate("syntax", &candidate).send().await.unwrap()).await;
    assert_eq!(syntax["valid"], false);
    let full = ok(fixture.validate("full", &candidate).send().await.unwrap()).await;
    assert_eq!(full["valid"], true, "{full}");
    assert!(
        !full["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["level"] == "error")
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn full_validation_checks_unused_structure_without_applying_unused_settings() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let baseline = ok(fixture
        .validate("full", &fixture.originals["main.json"])
        .send()
        .await
        .unwrap())
    .await;
    let request = |content| {
        fixture.request(Method::POST, VALIDATE).json(&json!({
            "mode":"full","sources":[
                {"id":"main","path":"main.json","content":fixture.originals["main.json"]},
                {"id":"unused","path":"unused.json","content":content}
            ]
        }))
    };
    let unused = r#"{"global":{"nfqueue_enable":"invalid"},"unknown":{}}"#;
    let valid = ok(request(unused).send().await.unwrap()).await;
    assert_eq!(valid["valid"], true, "{valid}");
    assert_eq!(valid["diagnostics"], baseline["diagnostics"]);
    for malformed in [
        "{\"global\": ",
        "{\"include\":[\"../nested.json\"]}",
        "\"not-an-object\"",
    ] {
        let invalid = ok(request(malformed).send().await.unwrap()).await;
        assert_eq!(invalid["valid"], false);
        diagnostics(&invalid["diagnostics"], "unused", "nested.json");
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn full_validation_counts_unused_sources_with_every_host_materialization() {
    let fixture = Fixture::new(Access::Admin, false).await;
    std::fs::write(fixture.path("hosts.rules"), "full:alias.test 192.0.2.1\n").unwrap();
    let candidate = |count| {
        let hosts: Vec<_> = (0..count)
            .map(|index| {
                format!(
                    "{}/{}hosts.rules",
                    fixture.directory.path().display(),
                    "./".repeat(index)
                )
            })
            .collect();
        json!({
            "global": {"nfqueue_enable": false},
            "route": {"final": "direct"},
            "dns": {"use_host": hosts}
        })
        .to_string()
    };
    let full = candidate(31);
    let without_unused = ok(fixture.validate("full", &full).send().await.unwrap()).await;
    assert_eq!(without_unused["valid"], true, "{without_unused}");
    let request = |content| {
        fixture.request(Method::POST, VALIDATE).json(&json!({
            "mode":"full","sources":[
                {"id":"main","path":"main.json","content":content},
                {"id":"unused","path":"unused.json","content":"{}\n"}
            ]
        }))
    };
    let at_limit = ok(request(candidate(30)).send().await.unwrap()).await;
    assert_eq!(at_limit["valid"], true, "{at_limit}");
    error(
        request(full).send().await.unwrap(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "request_too_large",
    )
    .await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn validation_ids_and_display_paths_cannot_expand_file_authority() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let before = fixture.get(CONFIG).await;
    let before_disk = disk(fixture.directory.path());
    for sources in [
        json!([{"id":"same","content":""},{"id":"same","content":""}]),
        json!([{"id":"a","path":"main.json","content":""},{"id":"b","path":"main.json","content":""}]),
        json!([{"id":"../private","content":""}]),
    ] {
        error(
            fixture
                .request(Method::POST, VALIDATE)
                .json(&json!({"mode":"syntax","sources":sources}))
                .send()
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    for (entry, path) in [
        ("main.json", "../outside.json"),
        ("main.json", "/tmp/outside.json"),
        ("main.json", "notes.txt"),
        ("editable.json", "locked.json"),
    ] {
        error(
            fixture
                .request(Method::POST, VALIDATE)
                .json(&json!({
                    "mode":"full","sources":[
                        {"id":"main","path":entry,"content":fixture.originals["main.json"]},
                        {"id":"outside","path":path,"content":"{}\n"}
                    ]
                }))
                .send()
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    let syntax = ok(fixture.request(Method::POST, VALIDATE).json(&json!({
        "mode":"syntax","sources":[{"id":"label","path":"../not-opened.json","content":r#"{"route":{"final":"direct"}}"#}]
    })).send().await.unwrap()).await;
    assert_eq!(syntax["valid"], true);
    // Returned entry-relative paths can be echoed without expanding file authority.
    let echoed_sources: Vec<_> = before["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["content"].is_string())
        .map(|row| json!({"id":row["id"],"path":row["path"],"content":row["content"]}))
        .collect();
    assert!(echoed_sources.len() > 1);
    let echoed = ok(fixture
        .request(Method::POST, VALIDATE)
        .json(&json!({
            "mode":"full","sources":echoed_sources
        }))
        .send()
        .await
        .unwrap())
    .await;
    assert_eq!(echoed["valid"], true);
    let outside = tempfile::tempdir().unwrap();
    let outside_path = outside.path().join("outside.json");
    std::fs::write(&outside_path, r#"{"route":{"final":"block"}}"#).unwrap();
    let escaping =
        fixture.originals["main.json"].replace("locked.json", outside_path.to_str().unwrap());
    let result = ok(fixture.validate("full", &escaping).send().await.unwrap()).await;
    assert_eq!(result["valid"], false);
    diagnostics(
        &result["diagnostics"],
        "candidate",
        outside_path.to_str().unwrap(),
    );
    assert_eq!(disk(fixture.directory.path()), before_disk);
    assert_eq!(fixture.get(CONFIG).await, before);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn request_bodies_name_the_failing_field_without_echoing_values() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let before_disk = disk(fixture.directory.path());
    for (method, path, body, details) in [
        (
            Method::POST,
            VALIDATE,
            json!({"mode":"syntax","sources":[{"content":["PRIVATE"]}]}),
            json!({"field":"sources[0].content","kind":"wrong_type"}),
        ),
        (
            Method::POST,
            "/api/v1/nodes",
            json!({"name":"PRIVATE"}),
            json!({
                "field":"link","kind":"missing","stage":"admission",
                "written":false,"committed":false
            }),
        ),
        (
            Method::PUT,
            "/api/v1/groups/PRIVATE/selection",
            json!({"member_id":"PRIVATE","network":"PRIVATE"}),
            json!({"field":"network","kind":"invalid_value"}),
        ),
    ] {
        let response = fixture
            .request(method, path)
            .json(&body)
            .send()
            .await
            .unwrap();
        let body = error(response, StatusCode::BAD_REQUEST, "invalid_request").await;
        assert_eq!(body["error"]["details"], details, "{path}");
        assert!(!body.to_string().contains("PRIVATE"), "{body}");
    }
    assert_eq!(disk(fixture.directory.path()), before_disk);
    fixture.shutdown().await;
}

#[tokio::test]
async fn failed_reload_reports_the_diagnostics_of_the_file_on_disk() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let before = fixture.get(CONFIG).await;
    std::fs::write(
        fixture.path("locked.json"),
        "{\n  \"outbounds\": [\n    broken\n  ]\n}\n",
    )
    .unwrap();
    let operation = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    let terminal = fixture.terminal(&operation).await;
    assert_eq!(terminal["status"], "failed");
    let error = &terminal["error"];
    assert_eq!(error["code"], "unsupported_value");
    assert_eq!(error["message"], "Configuration validation failed");
    let rows = error["details"]["diagnostics"].as_array().unwrap();
    let row = rows.iter().find(|row| row["level"] == "error").unwrap();
    assert_eq!(row["code"], "invalid-json-syntax", "{row}");
    assert_eq!(row["line"], 3, "{row}");
    assert_eq!(
        row["source_id"],
        source(&before, &fixture.originals["locked.json"])["id"],
        "{row}"
    );
    assert!(!error.to_string().contains(SECRET));
    fixture.assert_last_reload(&terminal).await;
    assert_eq!(fixture.get(CONFIG).await, before);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn failed_reload_keeps_the_error_rows_when_warnings_overflow_details() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let mut includes = Vec::new();
    for index in 0..10 {
        let name = format!("warn-{index}.json");
        std::fs::write(
            fixture.path(&name),
            serde_json::to_string_pretty(&json!({
                "experimental": {
                    "native_api": {
                        "probe_allowed_cidrs": [],
                        "probe_allowed_ports": []
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        includes.push(name);
    }
    std::fs::write(
        fixture.path("locked.json"),
        serde_json::to_string_pretty(&json!({
            "include": includes,
            "outbounds": [{"tag": "broken", "type": "honk"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let operation = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    let terminal = fixture.terminal(&operation).await;
    let rows = terminal["error"]["details"]["diagnostics"]
        .as_array()
        .unwrap_or_else(|| panic!("{terminal}"));
    assert!(rows.iter().all(|row| row["level"] == "error"), "{rows:?}");
    assert!(
        rows.iter()
            .any(|row| row["code"] == "invalid-structured-config"),
        "{rows:?}"
    );
    fixture.assert_last_reload(&terminal).await;
    fixture.shutdown().await;
}
