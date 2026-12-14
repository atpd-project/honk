## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V74 80-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **456.7 MB/s (409–633)** | 503.9 MB/s (315–562) | -9.4% | **1680.3 MB/s (1290–2018)** | 864.4 MB/s (809–885) | +94.4% | 1.07 / 1.40 ms |
| `ss-chacha20` | **581.7 MB/s (277–662)** | 383.9 MB/s (302–555) | +51.5% | **1168.1 MB/s (1135–1295)** | 741.5 MB/s (722–791) | +57.5% | 1.13 / 1.39 ms |
| `ss-2022` | **723.9 MB/s (415–2049)** | 614.9 MB/s (431–699) | +17.7% | **2000.5 MB/s (1553–2223)** | 1591.8 MB/s (1311–1657) | +25.7% | 1.12 / 1.45 ms |
| `vless-plain` | **1158.4 MB/s (304–1927)** | 2053.9 MB/s (1309–2416) | -43.6% | **2976.8 MB/s (2500–4002)** | 2653.2 MB/s (2590–2809) | +12.2% | 1.18 / 1.48 ms |
| `vless-tls-vision` | **861.4 MB/s (691–1137)** | 416.0 MB/s (396–581) | +107.1% | **1213.6 MB/s (1203–1348)** | 949.0 MB/s (792–962) | +27.9% | 4.85 / 2.20 ms |
| `trojan-tls` | **808.2 MB/s (525–1113)** | 502.8 MB/s (396–582) | +60.8% | **1326.4 MB/s (1257–1453)** | 943.5 MB/s (889–1010) | +40.6% | 4.78 / 2.14 ms |
| `hysteria2` | **224.5 MB/s (201–237)** | 60.6 MB/s (58–76) | +270.4% | **232.8 MB/s (228–237)** | 140.3 MB/s (138–143) | +66.0% | 1.22 / 1.38 ms |
| `snell-v6` | **514.1 MB/s (456–569)** | 366.0 MB/s (330–423) | +40.5% | **859.7 MB/s (769–866)** | 757.7 MB/s (725–787) | +13.5% | 1.32 / 1.72 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.45 / 0.59 ms | 1.07 / 1.40 ms | - |
| `ss-chacha20` | 0.50 / 0.57 ms | 1.13 / 1.39 ms | - |
| `ss-2022` | 0.46 / 0.63 ms | 1.12 / 1.45 ms | - |
| `vless-plain` | 0.45 / 0.64 ms | 1.18 / 1.48 ms | - |
| `vless-tls-vision` | 4.00 / 1.36 ms | 4.85 / 2.20 ms | 13.60 / 1.21 ms |
| `trojan-tls` | 3.96 / 1.35 ms | 4.78 / 2.14 ms | 12.73 / 1.17 ms |
| `hysteria2` | 0.30 / 0.38 ms | 1.22 / 1.38 ms | - |
| `snell-v6` | 0.49 / 0.56 ms | 1.32 / 1.72 ms | - |
