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
| `ss-aes256` | **591.0 MB/s (437–796)** | 433.3 MB/s (335–755) | +36.4% | **2541.3 MB/s (1747–2603)** | 1063.2 MB/s (1019–1102) | +139.0% | 7.37 / 12.45 ms |
| `ss-chacha20` | **938.9 MB/s (509–1318)** | 336.2 MB/s (270–445) | +179.3% | **1623.8 MB/s (1507–1645)** | 824.1 MB/s (785–853) | +97.0% | 15.39 / 1.26 ms |
| `ss-2022` | **1208.7 MB/s (489–2320)** | 548.2 MB/s (370–1191) | +120.5% | **2895.0 MB/s (2268–3071)** | 2022.7 MB/s (1408–2168) | +43.1% | 15.64 / 14.77 ms |
| `vless-plain` | **1745.2 MB/s (852–3775)** | 939.0 MB/s (687–4519) | +85.8% | **4028.9 MB/s (3048–4498)** | 2993.9 MB/s (2574–4157) | +34.6% | 14.56 / 6.34 ms |
| `vless-tls-vision` | **775.0 MB/s (667–1724)** | 632.8 MB/s (476–757) | +22.5% | **1820.4 MB/s (1728–1989)** | 1179.1 MB/s (1129–1327) | +54.4% | 15.65 / 1.71 ms |
| `trojan-tls` | **971.2 MB/s (737–1565)** | 733.7 MB/s (499–783) | +32.4% | **1771.3 MB/s (1659–2167)** | 1261.8 MB/s (1010–1322) | +40.4% | 15.31 / 1.71 ms |
| `hysteria2` | **305.8 MB/s (276–310)** | 32.9 MB/s (31–39) | +829.7% | **321.7 MB/s (319–335)** | 126.9 MB/s (118–142) | +153.6% | 1.05 / 1.22 ms |
| `snell-v6` | **626.0 MB/s (517–866)** | 367.2 MB/s (315–640) | +70.5% | **1241.8 MB/s (1133–1455)** | 965.2 MB/s (825–985) | +28.7% | 13.38 / 1.43 ms |

### 3. Latency Breakdown (sequential p50)

`connect` = SOCKS5 CONNECT to reply (client dial + server accept); `server TLS` = Python TLS client to the server port.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) | server TLS (`honk` / `sb`) |
| :--- | ---: | ---: | ---: |
| `ss-aes256` | 6.64 / 11.74 ms | 7.37 / 12.45 ms | - |
| `ss-chacha20` | 14.46 / 0.48 ms | 15.39 / 1.26 ms | - |
| `ss-2022` | 14.86 / 13.92 ms | 15.64 / 14.77 ms | - |
| `vless-plain` | 13.77 / 5.60 ms | 14.56 / 6.34 ms | - |
| `vless-tls-vision` | 14.58 / 1.05 ms | 15.65 / 1.71 ms | 15.50 / 1.00 ms |
| `trojan-tls` | 14.32 / 1.03 ms | 15.31 / 1.71 ms | 15.51 / 0.95 ms |
| `hysteria2` | 0.26 / 0.34 ms | 1.05 / 1.22 ms | - |
| `snell-v6` | 12.71 / 0.47 ms | 13.38 / 1.43 ms | - |
