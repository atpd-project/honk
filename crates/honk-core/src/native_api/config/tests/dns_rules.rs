use super::*;

fn main_dns() -> Value {
    json!({
        "upstream": [
            {"name": "alidns", "address": "223.5.5.5:53", "protocol": "udp"},
            {"name": "googledns", "address": "8.8.8.8:53", "protocol": "tcp"}
        ],
        "routing": {
            "request": {
                "rules": [
                    {
                        "conditions": [{"type": "qname", "matchers": [{"suffix": "example.com"}]}],
                        "action": {"upstream": "alidns"}
                    },
                    {
                        "conditions": [{"type": "qtype", "types": [28]}],
                        "action": "reject"
                    }
                ]
            }
        }
    })
}

fn locked_dns() -> String {
    serde_json::to_string_pretty(&json!({
        "_note": "domestic",
        "dns": {
            "routing": {
                "request": {
                    "rules": [
                        {
                            "conditions": [{"type": "qname", "matchers": [{"keyword": "internal"}]}],
                            "action": "as_is"
                        }
                    ],
                    "fallback": {"upstream": "googledns"}
                },
                "response": {
                    "rules": [
                        {
                            "conditions": [
                                {"type": "upstream", "names": ["googledns"]},
                                {"type": "ip", "cidrs": ["10.0.0.0/8"]}
                            ],
                            "action": {"upstream": "alidns"}
                        }
                    ]
                }
            }
        }
    }))
    .unwrap()
}

/// The source row whose id the rule names, and its parsed JSON document.
fn at<'c>(config: &'c Value, rule: &Value) -> (&'c Value, Value) {
    let source = &rule["source"];
    let row = config["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == source["source_id"])
        .unwrap();
    let doc: Value = serde_json::from_str(row["content"].as_str().unwrap()).unwrap();
    (row, doc)
}

#[tokio::test]
async fn dns_rules_list_both_lists_across_sources_with_spliceable_locations() {
    let fixture = Fixture::new_custom(Access::Metadata, false, |_, files| {
        let main = files.get_mut("main.json").unwrap();
        let mut parsed: Value = serde_json::from_str(main).unwrap();
        parsed["dns"] = main_dns();
        *main = serde_json::to_string_pretty(&parsed).unwrap();
        files.insert("locked.json", locked_dns());
    })
    .await;
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(
        capabilities["resources"]["dns_rules"],
        json!({"available":true,"max_rules":4096})
    );
    let config = fixture.get(CONFIG).await;
    let rules = fixture.get("/api/v1/dns/rules").await;
    let generation = rules["generation_id"].as_str().unwrap();
    assert_eq!(
        rules["request"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| (
                rule["rule_id"].as_str().unwrap().strip_prefix(generation),
                rule["index"].as_u64().unwrap(),
                rule["action"].as_str().unwrap(),
                rule["upstream"].as_str(),
                rule["kind"].as_str().unwrap(),
            ))
            .collect::<Vec<_>>(),
        [
            (
                Some(":dns_request:rule:0"),
                0,
                "upstream",
                Some("alidns"),
                "rule"
            ),
            (Some(":dns_request:rule:1"), 1, "reject", None, "rule"),
            (Some(":dns_request:rule:2"), 2, "asis", None, "rule"),
            (
                Some(":dns_request:fallback"),
                3,
                "upstream",
                Some("googledns"),
                "fallback"
            ),
        ]
    );
    for (rule, file) in [
        (&rules["request"][0], "main.json"),
        (&rules["request"][1], "main.json"),
        (&rules["request"][2], "locked.json"),
        (&rules["request"][3], "locked.json"),
        (&rules["response"][0], "locked.json"),
    ] {
        assert_eq!(rule["source"]["file"], file, "{rule}");
        assert_eq!(rule["source"]["line"], 1, "{rule}");
        assert_eq!(rule["source"]["column"], 1, "{rule}");
        let (row, doc) = at(&config, rule);
        assert_eq!(row["path"], file);
        let expr: Value = serde_json::from_str(rule["expression"].as_str().unwrap()).unwrap();
        let serialized_doc = serde_json::to_string(&doc).unwrap();
        let serialized_expr = serde_json::to_string(&expr).unwrap();
        assert!(
            serialized_doc.contains(&serialized_expr),
            "{serialized_doc} does not contain {serialized_expr}"
        );
    }
    assert_eq!(
        rules["response"],
        json!([
            {
                "rule_id": format!("{generation}:dns_response:rule:0"),
                "index": 0,
                "expression": rules["response"][0]["expression"],
                "action": "requery",
                "upstream": "alidns",
                "source": rules["response"][0]["source"],
                "kind": "rule",
            },
            {
                "rule_id": format!("{generation}:dns_response:fallback"),
                "index": 1,
                "expression": "fallback: accept",
                "action": "accept",
                "upstream": null,
                "source": null,
                "kind": "fallback",
            },
        ])
    );
    let encoded = rules.to_string();
    for withheld in [
        SECRET,
        "domestic",
        fixture.directory.path().to_str().unwrap(),
    ] {
        assert!(!encoded.contains(withheld), "{withheld}");
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn dns_rules_without_dns_routing_list_only_default_fallbacks() {
    let fixture = Fixture::new(Access::Metadata, false).await;
    let rules = fixture.get("/api/v1/dns/rules").await;
    let generation = rules["generation_id"].as_str().unwrap();
    assert_eq!(
        rules,
        json!({
            "generation_id": generation,
            "request": [{
                "rule_id": format!("{generation}:dns_request:fallback"),
                "index": 0,
                "expression": "fallback: default",
                "action": "upstream",
                "upstream": "default",
                "source": null,
                "kind": "fallback",
            }],
            "response": [{
                "rule_id": format!("{generation}:dns_response:fallback"),
                "index": 0,
                "expression": "fallback: accept",
                "action": "accept",
                "upstream": null,
                "source": null,
                "kind": "fallback",
            }],
        })
    );
    fixture.shutdown().await;
}
