## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.55 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)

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
| `ss-aes256` | **832.4 MB/s (523–1050)** | 524.2 MB/s (409–703) | +58.8% | **2227.6 MB/s (1308–2622)** | 1149.1 MB/s (976–1166) | +93.9% | 0.87 / 1.09 ms |
| `ss-chacha20` | **1169.3 MB/s (722–1197)** | 526.9 MB/s (498–618) | +121.9% | **1590.2 MB/s (1563–1699)** | 1058.7 MB/s (990–1090) | +50.2% | 0.90 / 1.12 ms |
| `ss-2022` | **2295.7 MB/s (1775–2592)** | 1014.9 MB/s (415–1591) | +126.2% | **2816.1 MB/s (2135–2990)** | 2120.3 MB/s (1716–2174) | +32.8% | 0.95 / 1.06 ms |
| `vless-plain` | **2989.8 MB/s (1044–3326)** | 3572.3 MB/s (628–4340) | -16.3% | **4105.9 MB/s (3853–4676)** | 4026.5 MB/s (3274–4197) | +2.0% | 0.88 / 1.08 ms |
| `vless-tls-vision` | **1505.1 MB/s (688–1686)** | 758.0 MB/s (589–797) | +98.6% | **1999.9 MB/s (1675–2247)** | 1239.2 MB/s (1073–1264) | +61.4% | 15.12 / 2.26 ms |
| `trojan-tls` | **1359.4 MB/s (891–1702)** | 784.0 MB/s (516–952) | +73.4% | **2039.6 MB/s (1853–2252)** | 1268.3 MB/s (1214–1278) | +60.8% | 3.34 / 1.68 ms |
| `hysteria2` | **349.6 MB/s (271–368)** | 28.3 MB/s (25–34) | +1135.4% | **335.5 MB/s (293–348)** | 122.0 MB/s (111–134) | +175.1% | 0.94 / 1.23 ms |
| `snell-v6` | **686.0 MB/s (542–968)** | 587.8 MB/s (388–672) | +16.7% | **1247.5 MB/s (1044–1253)** | 948.4 MB/s (926–1012) | +31.5% | 1.02 / 6.73 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.38 / 0.43 ms | 0.87 / 1.09 ms | - |
| `ss-chacha20` | 0.39 / 0.45 ms | 0.90 / 1.12 ms | - |
| `ss-2022` | 0.39 / 0.47 ms | 0.95 / 1.06 ms | - |
| `vless-plain` | 0.35 / 0.44 ms | 0.88 / 1.08 ms | - |
| `vless-tls-vision` | 14.48 / 1.29 ms | 15.12 / 2.26 ms | 1.84 / 0.91 ms |
| `trojan-tls` | 2.71 / 1.03 ms | 3.34 / 1.68 ms | 1.55 / 0.89 ms |
| `hysteria2` | 0.24 / 0.30 ms | 0.94 / 1.23 ms | - |
| `snell-v6` | 0.38 / 5.54 ms | 1.02 / 6.73 ms | - |
