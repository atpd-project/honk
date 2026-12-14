## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `13.54 MiB` | **sing-box.exe**: `81.65 MiB` (`sing-box version reF1nd-testing-6b91b2e4`)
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
| `ss-aes256` | **1021.5 MB/s (743–1947)** | 644.9 MB/s (470–835) | +58.4% | **2535.1 MB/s (2326–2618)** | 1158.2 MB/s (792–1180) | +118.9% | 15.64 / 14.09 ms |
| `ss-chacha20` | **769.5 MB/s (609–1270)** | 496.0 MB/s (395–536) | +55.1% | **1563.0 MB/s (1221–1715)** | 1050.5 MB/s (1032–1083) | +48.8% | 1.15 / 6.94 ms |
| `ss-2022` | **1000.0 MB/s (637–2558)** | 707.8 MB/s (327–1047) | +41.3% | **2836.9 MB/s (2256–3115)** | 2044.6 MB/s (1846–2214) | +38.7% | 15.39 / 11.74 ms |
| `vless-plain` | **974.4 MB/s (727–1475)** | 1283.7 MB/s (903–4344) | -24.1% | **3268.1 MB/s (2179–3812)** | 3878.1 MB/s (2837–3972) | -15.7% | 1.06 / 1.41 ms |
| `vless-tls-vision` | **1037.5 MB/s (660–1041)** | 629.8 MB/s (291–973) | +64.7% | **1860.9 MB/s (1739–2048)** | 1211.4 MB/s (1189–1374) | +53.6% | 3.47 / 15.57 ms |
| `trojan-tls` | **906.7 MB/s (506–1449)** | 727.6 MB/s (341–816) | +24.6% | **1906.6 MB/s (1734–2005)** | 1308.2 MB/s (1194–1376) | +45.7% | 3.91 / 1.91 ms |
| `hysteria2` | **375.2 MB/s (336–417)** | 36.7 MB/s (28–40) | +922.7% | **368.7 MB/s (355–407)** | 132.8 MB/s (124–139) | +177.5% | 1.35 / 1.85 ms |
| `snell-v6` | **680.0 MB/s (633–733)** | 443.0 MB/s (392–663) | +53.5% | **1272.5 MB/s (1265–1410)** | 950.8 MB/s (754–1067) | +33.8% | 1.44 / 1.53 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 14.77 / 12.80 ms | 15.64 / 14.09 ms | - |
| `ss-chacha20` | 0.47 / 5.87 ms | 1.15 / 6.94 ms | - |
| `ss-2022` | 14.54 / 10.82 ms | 15.39 / 11.74 ms | - |
| `vless-plain` | 0.44 / 0.59 ms | 1.06 / 1.41 ms | - |
| `vless-tls-vision` | 2.74 / 14.37 ms | 3.47 / 15.57 ms | 15.30 / 0.98 ms |
| `trojan-tls` | 3.04 / 1.16 ms | 3.91 / 1.91 ms | 15.36 / 1.11 ms |
| `hysteria2` | 0.42 / 0.51 ms | 1.35 / 1.85 ms | - |
| `snell-v6` | 0.55 / 0.49 ms | 1.44 / 1.53 ms | - |
