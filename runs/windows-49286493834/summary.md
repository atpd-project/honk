## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `slow`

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

### 2. End-to-End Speed Comparison (`honk.exe↔honk.exe` vs `sing-box.exe↔sing-box.exe`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **1001.6 MB/s (422–1466)** | 344.4 MB/s (303–363) | +190.8% | **1829.7 MB/s (1725–1948)** | 497.2 MB/s (395–527) | +268.0% | 1.09 / 2.00 ms |
| `ss-chacha20` | **698.6 MB/s (483–1066)** | 296.2 MB/s (234–348) | +135.9% | **1297.0 MB/s (1172–1342)** | 501.8 MB/s (338–598) | +158.5% | 1.11 / 1.78 ms |
| `ss-2022` | **1885.7 MB/s (1077–2210)** | 577.0 MB/s (450–907) | +226.8% | **2182.4 MB/s (1942–2518)** | 922.0 MB/s (735–1007) | +136.7% | 1.16 / 1.70 ms |
| `vless-plain` | **2750.4 MB/s (673–2994)** | 418.3 MB/s (266–502) | +557.6% | **3499.1 MB/s (2627–3899)** | 2196.4 MB/s (1472–2282) | +59.3% | 1.13 / 1.52 ms |
| `vless-tls-vision` | **994.6 MB/s (595–1085)** | 463.7 MB/s (353–511) | +114.5% | **1130.7 MB/s (1074–1158)** | 607.2 MB/s (576–621) | +86.2% | 4.94 / 2.56 ms |
| `trojan-tls` | **680.9 MB/s (641–1072)** | 441.4 MB/s (344–459) | +54.2% | **1210.1 MB/s (1134–1240)** | 515.2 MB/s (434–626) | +134.9% | 5.04 / 2.44 ms |
| `hysteria2` | **199.7 MB/s (181–202)** | 121.8 MB/s (98–148) | +63.9% | **209.1 MB/s (199–213)** | 128.9 MB/s (129–131) | +62.2% | 1.23 / 1.55 ms |
| `snell-v6` | **452.2 MB/s (298–590)** | 340.1 MB/s (272–352) | +33.0% | **757.4 MB/s (694–937)** | 388.0 MB/s (334–480) | +95.2% | 1.42 / 2.05 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.49 / 0.73 ms | 1.09 / 2.00 ms | - |
| `ss-chacha20` | 0.48 / 0.67 ms | 1.11 / 1.78 ms | - |
| `ss-2022` | 0.48 / 0.75 ms | 1.16 / 1.70 ms | - |
| `vless-plain` | 0.46 / 0.65 ms | 1.13 / 1.52 ms | - |
| `vless-tls-vision` | 4.01 / 1.56 ms | 4.94 / 2.56 ms | 13.72 / 1.29 ms |
| `trojan-tls` | 4.12 / 1.53 ms | 5.04 / 2.44 ms | 13.76 / 1.39 ms |
| `hysteria2` | 0.30 / 0.42 ms | 1.23 / 1.55 ms | - |
| `snell-v6` | 0.52 / 0.67 ms | 1.42 / 2.05 ms | - |
