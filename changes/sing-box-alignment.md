Changed

- Switched configuration loading, includes, source administration, examples (`config.json`, `config.min.json`), systemd/packaging, fuzzers, and CI/benchmark scripts exclusively to JSON (supporting canonical `honk` JSON and native `sing-box` JSON), removing the legacy `.dae` DSL parser, oracle (`tools/dae-parse`), and `.dae` example/conformance fixtures.
