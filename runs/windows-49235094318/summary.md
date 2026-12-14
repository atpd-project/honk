## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.56 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `fast`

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
| `ss-aes256` | **1085.2 MB/s (486–1775)** | 399.2 MB/s (366–633) | +171.9% | **1973.5 MB/s (1342–2464)** | 746.1 MB/s (687–757) | +164.5% | 1.56 / 2.09 ms |
| `ss-chacha20` | **506.0 MB/s (395–682)** | 511.3 MB/s (365–548) | -1.1% | **1532.5 MB/s (1334–1573)** | 688.1 MB/s (650–692) | +122.7% | 15.59 / 2.05 ms |
| `ss-2022` | **1011.5 MB/s (694–2227)** | 441.2 MB/s (348–662) | +129.2% | **2239.3 MB/s (1593–2558)** | 1437.5 MB/s (1277–1515) | +55.8% | 1.24 / 13.65 ms |
| `vless-plain` | **2189.6 MB/s (926–3168)** | 418.1 MB/s (286–755) | +423.6% | **4020.7 MB/s (2662–4459)** | 2192.4 MB/s (1993–2722) | +83.4% | 15.00 / 1.47 ms |
| `vless-tls-vision` | **641.6 MB/s (453–1277)** | 560.2 MB/s (531–700) | +14.5% | **1844.7 MB/s (1398–1985)** | 838.7 MB/s (821–851) | +119.9% | 15.71 / 13.29 ms |
| `trojan-tls` | **729.3 MB/s (605–1356)** | 524.0 MB/s (511–810) | +39.2% | **1671.2 MB/s (1307–1723)** | 899.2 MB/s (802–957) | +85.9% | 15.71 / 2.47 ms |
| `hysteria2` | **280.3 MB/s (269–311)** | 108.7 MB/s (83–111) | +158.0% | **300.4 MB/s (294–311)** | 186.8 MB/s (169–190) | +60.8% | 15.33 / 3.15 ms |
| `snell-v6` | **506.8 MB/s (428–738)** | 470.9 MB/s (400–526) | +7.6% | **933.1 MB/s (719–1069)** | 601.9 MB/s (533–704) | +55.0% | 1.52 / 2.06 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.72 / 0.78 ms | 1.56 / 2.09 ms | - |
| `ss-chacha20` | 14.57 / 0.72 ms | 15.59 / 2.05 ms | - |
| `ss-2022` | 0.51 / 12.42 ms | 1.24 / 13.65 ms | - |
| `vless-plain` | 13.94 / 0.63 ms | 15.00 / 1.47 ms | - |
| `vless-tls-vision` | 14.42 / 11.91 ms | 15.71 / 13.29 ms | 15.46 / 1.64 ms |
| `trojan-tls` | 14.44 / 1.52 ms | 15.71 / 2.47 ms | 15.42 / 7.05 ms |
| `hysteria2` | 13.56 / 0.76 ms | 15.33 / 3.15 ms | - |
| `snell-v6` | 0.55 / 0.66 ms | 1.52 / 2.06 ms | - |
