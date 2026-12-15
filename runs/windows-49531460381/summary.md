## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `15.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | HTTP proxy verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `routing-block` | **PASS** | blocked.invalid rejected |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |

### 2. Windows Client Speed Comparison (`honk.exe` vs `sing-box.exe` client, `shared sing-box backend`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **500.8 MB/s (471–537)** | 309.6 MB/s (259–342) | +61.7% | **802.6 MB/s (753–875)** | 553.9 MB/s (527–569) | +44.9% | 1.78 / 1.93 ms |
| `ss-chacha20` | **493.0 MB/s (436–565)** | 306.9 MB/s (224–337) | +60.7% | **653.9 MB/s (648–663)** | 513.2 MB/s (480–518) | +27.4% | 1.80 / 2.02 ms |
| `ss-2022` | **621.0 MB/s (495–1084)** | 533.1 MB/s (412–668) | +16.5% | **1191.3 MB/s (1157–1263)** | 1158.6 MB/s (941–1204) | +2.8% | 1.81 / 2.03 ms |
| `vless-plain` | **1181.9 MB/s (924–2025)** | 671.3 MB/s (509–1588) | +76.0% | **2136.9 MB/s (1971–2267)** | 2266.1 MB/s (1911–2475) | -5.7% | 1.99 / 1.94 ms |
| `vless-tls-vision` | **427.5 MB/s (362–495)** | 365.6 MB/s (351–378) | +16.9% | **635.4 MB/s (548–667)** | 608.6 MB/s (575–639) | +4.4% | 5.37 / 2.98 ms |
| `trojan-tls` | **487.5 MB/s (451–567)** | 382.2 MB/s (375–422) | +27.5% | **789.5 MB/s (759–808)** | 602.0 MB/s (591–631) | +31.2% | 5.01 / 2.84 ms |
| `hysteria2` | **99.7 MB/s (97–103)** | 90.8 MB/s (90–95) | +9.7% | **103.5 MB/s (102–105)** | 88.5 MB/s (87–89) | +17.0% | 1.78 / 1.99 ms |
| `snell-v6` | **752.0 MB/s (642–778)** | 272.9 MB/s (270–290) | +175.6% | **987.6 MB/s (950–990)** | 477.6 MB/s (472–500) | +106.8% | 2.28 / 2.47 ms |

### 3. Client Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.70 / 0.77 ms | 1.78 / 1.93 ms |
| `ss-chacha20` | 0.73 / 0.82 ms | 1.80 / 2.02 ms |
| `ss-2022` | 0.75 / 0.95 ms | 1.81 / 2.03 ms |
| `vless-plain` | 0.79 / 0.83 ms | 1.99 / 1.94 ms |
| `vless-tls-vision` | 4.29 / 1.79 ms | 5.37 / 2.98 ms |
| `trojan-tls` | 4.03 / 1.77 ms | 5.01 / 2.84 ms |
| `hysteria2` | 0.45 / 0.54 ms | 1.78 / 1.99 ms |
| `snell-v6` | 0.88 / 0.89 ms | 2.28 / 2.47 ms |
