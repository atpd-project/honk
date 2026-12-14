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
| `ss-aes256` | **647.3 MB/s (506–1366)** | 408.4 MB/s (352–481) | +58.5% | **1869.3 MB/s (1699–1930)** | 804.0 MB/s (758–818) | +132.5% | 1.12 / 1.46 ms |
| `ss-chacha20` | **654.1 MB/s (542–974)** | 416.6 MB/s (322–455) | +57.0% | **1209.7 MB/s (1186–1247)** | 702.4 MB/s (692–750) | +72.2% | 1.14 / 6.93 ms |
| `ss-2022` | **975.9 MB/s (683–1221)** | 556.2 MB/s (437–797) | +75.5% | **1915.5 MB/s (1762–2206)** | 1514.6 MB/s (1330–1555) | +26.5% | 1.65 / 13.91 ms |
| `vless-plain` | **1930.7 MB/s (659–2504)** | 2307.7 MB/s (693–2814) | -16.3% | **2333.6 MB/s (1658–2949)** | 2918.9 MB/s (2423–3069) | -20.1% | 14.91 / 1.40 ms |
| `vless-tls-vision` | **663.2 MB/s (603–1075)** | 459.0 MB/s (386–548) | +44.5% | **1182.6 MB/s (1006–1401)** | 720.2 MB/s (673–841) | +64.2% | 14.72 / 2.75 ms |
| `trojan-tls` | **694.1 MB/s (263–1040)** | 452.8 MB/s (361–527) | +53.3% | **1192.6 MB/s (1100–1423)** | 745.2 MB/s (708–758) | +60.0% | 4.91 / 2.17 ms |
| `hysteria2` | **207.5 MB/s (186–221)** | 73.3 MB/s (62–80) | +183.2% | **213.3 MB/s (210–215)** | 128.4 MB/s (126–131) | +66.1% | 1.35 / 1.43 ms |
| `snell-v6` | **592.6 MB/s (408–633)** | 320.1 MB/s (292–366) | +85.1% | **780.1 MB/s (692–891)** | 683.2 MB/s (663–722) | +14.2% | 1.59 / 1.76 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.46 / 0.58 ms | 1.12 / 1.46 ms | - |
| `ss-chacha20` | 0.50 / 5.76 ms | 1.14 / 6.93 ms | - |
| `ss-2022` | 0.86 / 13.05 ms | 1.65 / 13.91 ms | - |
| `vless-plain` | 13.81 / 0.60 ms | 14.91 / 1.40 ms | - |
| `vless-tls-vision` | 4.16 / 1.70 ms | 14.72 / 2.75 ms | 3.09 / 1.16 ms |
| `trojan-tls` | 4.04 / 1.36 ms | 4.91 / 2.17 ms | 3.14 / 1.22 ms |
| `hysteria2` | 0.33 / 0.39 ms | 1.35 / 1.43 ms | - |
| `snell-v6` | 0.58 / 0.59 ms | 1.59 / 1.76 ms | - |
