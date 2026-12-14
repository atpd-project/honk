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
| `ss-aes256` | **662.5 MB/s (386–952)** | 427.8 MB/s (327–558) | +54.9% | **1804.5 MB/s (1492–2052)** | 836.0 MB/s (696–863) | +115.8% | 1.09 / 1.48 ms |
| `ss-chacha20` | **849.6 MB/s (446–968)** | 471.8 MB/s (374–512) | +80.1% | **1196.5 MB/s (1017–1334)** | 753.0 MB/s (737–800) | +58.9% | 1.07 / 1.48 ms |
| `ss-2022` | **1045.6 MB/s (427–1934)** | 749.5 MB/s (346–1223) | +39.5% | **1995.3 MB/s (1867–2451)** | 1536.0 MB/s (1185–1667) | +29.9% | 1.25 / 1.35 ms |
| `vless-plain` | **992.3 MB/s (484–1297)** | 999.3 MB/s (542–1990) | -0.7% | **2779.3 MB/s (2518–3200)** | 3120.4 MB/s (2315–3290) | -10.9% | 1.17 / 1.37 ms |
| `vless-tls-vision` | **706.9 MB/s (651–1072)** | 556.5 MB/s (416–572) | +27.0% | **1297.0 MB/s (1227–1375)** | 907.1 MB/s (715–930) | +43.0% | 5.09 / 2.66 ms |
| `trojan-tls` | **678.8 MB/s (669–709)** | 555.0 MB/s (451–650) | +22.3% | **1340.8 MB/s (1234–1461)** | 786.3 MB/s (718–799) | +70.5% | 4.99 / 2.44 ms |
| `hysteria2` | **214.4 MB/s (204–232)** | 69.0 MB/s (63–74) | +210.8% | **234.5 MB/s (233–236)** | 139.6 MB/s (137–143) | +67.9% | 1.26 / 1.33 ms |
| `snell-v6` | **550.8 MB/s (387–687)** | 339.3 MB/s (288–479) | +62.3% | **755.8 MB/s (711–937)** | 729.5 MB/s (673–762) | +3.6% | 1.37 / 1.69 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 0.48 / 0.59 ms | 1.09 / 1.48 ms | - |
| `ss-chacha20` | 0.46 / 0.62 ms | 1.07 / 1.48 ms | - |
| `ss-2022` | 0.50 / 0.62 ms | 1.25 / 1.35 ms | - |
| `vless-plain` | 0.46 / 0.59 ms | 1.17 / 1.37 ms | - |
| `vless-tls-vision` | 4.10 / 1.62 ms | 5.09 / 2.66 ms | 15.72 / 1.26 ms |
| `trojan-tls` | 4.12 / 1.54 ms | 4.99 / 2.44 ms | 15.72 / 1.23 ms |
| `hysteria2` | 0.31 / 0.36 ms | 1.26 / 1.33 ms | - |
| `snell-v6` | 0.49 / 0.57 ms | 1.37 / 1.69 ms | - |
