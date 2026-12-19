## Windows `honk.exe` Functional E2E & Speed Comparison

- **honk.exe**: `22.71 MiB` | **sing-box.exe**: `79.46 MiB` (`sing-box version 1.15.0-beta.1-reF1nd`) | **concord.exe**: `43.03 MiB`
- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 16.0 GiB RAM, Windows/AMD64) | **Tier**: `mid`

### 1. Functional E2E Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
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
| `ss-aes256` | **2662.3 MB/s (2287–2696)** | 386.3 MB/s (280–401) | +589.2% | **3053.7 MB/s (2764–4332)** | 542.5 MB/s (514–587) | +462.8% | 1.12 / 1.93 ms |
| `ss-chacha20` | **2550.8 MB/s (1368–2647)** | 320.2 MB/s (227–368) | +696.6% | **2887.3 MB/s (2562–4256)** | 514.7 MB/s (494–526) | +461.0% | 1.32 / 1.89 ms |
| `ss-2022` | **2412.5 MB/s (1355–2620)** | 617.9 MB/s (417–837) | +290.5% | **3977.0 MB/s (2770–4491)** | 1106.1 MB/s (1032–1187) | +259.5% | 1.23 / 1.95 ms |
| `vless-plain` | **2578.1 MB/s (1413–2663)** | 1154.1 MB/s (670–2293) | +123.4% | **3656.4 MB/s (2875–4380)** | 2311.7 MB/s (1938–2528) | +58.2% | 1.11 / 1.87 ms |
| `vless-tls-vision` | **2487.5 MB/s (1460–3008)** | 387.8 MB/s (357–397) | +541.4% | **3214.1 MB/s (2882–4606)** | 629.1 MB/s (597–650) | +410.9% | 1.12 / 3.08 ms |
| `trojan-tls` | **2587.5 MB/s (2355–2719)** | 390.4 MB/s (333–443) | +562.8% | **3350.2 MB/s (3017–3869)** | 635.7 MB/s (615–643) | +427.0% | 1.12 / 2.99 ms |
| `hysteria2` | **2653.6 MB/s (2398–2836)** | 107.6 MB/s (89–111) | +2366.4% | **2973.5 MB/s (2765–3742)** | 96.2 MB/s (86–103) | +2990.3% | 1.13 / 1.91 ms |
| `snell-v6` | **2636.2 MB/s (1362–2709)** | 301.7 MB/s (289–344) | +773.8% | **3284.0 MB/s (2796–4646)** | 481.2 MB/s (460–504) | +582.5% | 1.15 / 2.35 ms |

### 3. Client Latency Breakdown (`shared sing-box backend`, sequential p50)

`connect` = SOCKS5 CONNECT to reply; `total` = SOCKS5 request end-to-end latency.

| Protocol | connect (`honk` / `sb`) | total (`honk` / `sb`) |
| :--- | ---: | ---: |
| `ss-aes256` | 0.58 / 0.76 ms | 1.12 / 1.93 ms |
| `ss-chacha20` | 0.70 / 0.76 ms | 1.32 / 1.89 ms |
| `ss-2022` | 0.62 / 0.89 ms | 1.23 / 1.95 ms |
| `vless-plain` | 0.57 / 0.78 ms | 1.11 / 1.87 ms |
| `vless-tls-vision` | 0.57 / 1.95 ms | 1.12 / 3.08 ms |
| `trojan-tls` | 0.57 / 1.94 ms | 1.12 / 2.99 ms |
| `hysteria2` | 0.58 / 0.48 ms | 1.13 / 1.91 ms |
| `snell-v6` | 0.60 / 0.80 ms | 1.15 / 2.35 ms |

### 4. Windows Client Speed Comparison (`honk.exe` vs `concord.exe` client, `shared sing-box backend`)

| Protocol | `honk` 1-Stream | `concord` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `concord` 4-Stream | 4-Stream Δ | p50 (`honk` / `cc`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **2662.3 MB/s (2287–2696)** | 638.8 MB/s (601–760) | +316.8% | **3053.7 MB/s (2764–4332)** | 634.1 MB/s (606–691) | +381.6% | 1.12 / 1.76 ms |
| `ss-chacha20` | **2550.8 MB/s (1368–2647)** | 608.9 MB/s (310–721) | +318.9% | **2887.3 MB/s (2562–4256)** | 623.2 MB/s (582–634) | +363.3% | 1.32 / 1.74 ms |
| `ss-2022` | **2412.5 MB/s (1355–2620)** | 737.9 MB/s (464–1010) | +226.9% | **3977.0 MB/s (2770–4491)** | 1305.3 MB/s (1169–1330) | +204.7% | 1.23 / 1.82 ms |
| `vless-plain` | **2578.1 MB/s (1413–2663)** | 667.9 MB/s (534–1516) | +286.0% | **3656.4 MB/s (2875–4380)** | 1910.2 MB/s (1619–2541) | +91.4% | 1.11 / 1.67 ms |
| `vless-tls-vision` | **2487.5 MB/s (1460–3008)** | 610.0 MB/s (387–754) | +307.8% | **3214.1 MB/s (2882–4606)** | 730.8 MB/s (676–743) | +339.8% | 1.12 / 2.61 ms |
| `trojan-tls` | **2587.5 MB/s (2355–2719)** | 533.4 MB/s (361–674) | +385.1% | **3350.2 MB/s (3017–3869)** | 732.6 MB/s (668–747) | +357.3% | 1.12 / 2.59 ms |
| `hysteria2` | **2653.6 MB/s (2398–2836)** | 71.5 MB/s (57–77) | +3608.7% | **2973.5 MB/s (2765–3742)** | 52.5 MB/s (52–55) | +5567.1% | 1.13 / 1.73 ms |
| `snell-v6` | **2636.2 MB/s (1362–2709)** | 671.2 MB/s (340–679) | +292.7% | **3284.0 MB/s (2796–4646)** | 950.7 MB/s (886–979) | +245.4% | 1.15 / 2.09 ms |
