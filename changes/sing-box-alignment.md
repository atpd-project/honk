Changed

- Switched configuration loading, includes, source administration, examples (`config.json`, `config.min.json`), systemd/packaging, fuzzers, and CI/benchmark scripts exclusively to JSON (supporting canonical `honk` JSON and native `sing-box` JSON), removing the legacy `.dae` DSL parser, oracle (`tools/dae-parse`), and `.dae` example/conformance fixtures.
- Pruned obsolete/non-standard outbound protocols (`Juicity` and `SudokuMask`) across configuration, outbound runtime, subscriptions, CI/interop, and docs while keeping `Snell` (v3–v6, QUIC proxy, and inbound) first-class.
