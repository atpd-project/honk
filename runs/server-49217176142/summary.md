## Unified `honk` Functional E2E & Stress Benchmark

### 1. Functional Interop & Fallback Matrix

| Test Case | Status | Details |
| :--- | :---: | :--- |
| `mixed-http` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-socks5` | **PASS** | 64 KiB SHA-256 verified |
| `ss-aes256` | **PASS** | 64 KiB SHA-256 verified |
| `ss-chacha20` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022` | **PASS** | 64 KiB SHA-256 verified |
| `ss-2022-multi` | **PASS** | 64 KiB SHA-256 verified |
| `vless-plain` | **PASS** | 64 KiB SHA-256 verified |
| `vless-tls-vision` | **PASS** | 64 KiB SHA-256 verified |
| `vless-reality-vision` | **PASS** | 64 KiB SHA-256 verified |
| `trojan-tls` | **PASS** | 64 KiB SHA-256 verified |
| `hysteria2` | **PASS** | 64 KiB SHA-256 verified |
| `snell-v6` | **PASS** | 64 KiB SHA-256 verified |
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. End-to-End Speed Comparison (`honk↔honk` vs `sing-box↔sing-box`)

1-Stream and 4-Stream are each the median of 5 runs, with their min–max in parentheses.

| Protocol | `honk` 1-Stream | `sing-box` 1-Stream | 1-Stream Δ | `honk` 4-Stream | `sing-box` 4-Stream | 4-Stream Δ | p50 (`honk` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **442.0 MB/s (433–467)** | 298.7 MB/s (260–301) | +48.0% | **632.1 MB/s (568–645)** | 491.1 MB/s (467–507) | +28.7% | 6.07 / 6.50 ms |
| `ss-chacha20` | **414.1 MB/s (402–440)** | 267.8 MB/s (247–302) | +54.6% | **558.9 MB/s (515–570)** | 445.2 MB/s (438–472) | +25.5% | 6.90 / 8.39 ms |
| `ss-2022` | **457.1 MB/s (444–528)** | 439.0 MB/s (422–444) | +4.1% | **677.9 MB/s (588–685)** | 611.3 MB/s (579–621) | +10.9% | 7.26 / 7.67 ms |
| `ss-2022-multi` | **503.5 MB/s (484–541)** | 436.6 MB/s (428–474) | +15.3% | **676.0 MB/s (649–716)** | 594.4 MB/s (582–614) | +13.7% | 7.65 / 7.05 ms |
| `vless-plain` | **640.9 MB/s (628–667)** | 581.5 MB/s (572–602) | +10.2% | **774.9 MB/s (642–803)** | 704.7 MB/s (690–778) | +10.0% | 5.46 / 7.79 ms |
| `vless-tls-vision` | **367.9 MB/s (366–370)** | 324.6 MB/s (303–336) | +13.4% | **582.8 MB/s (547–593)** | 485.4 MB/s (447–509) | +20.1% | 8.28 / 13.29 ms |
| `vless-reality-vision` | **370.1 MB/s (344–397)** | 318.6 MB/s (308–355) | +16.2% | **570.3 MB/s (562–585)** | 454.7 MB/s (450–474) | +25.4% | 7.40 / 31.90 ms |
| `trojan-tls` | **442.1 MB/s (393–467)** | 314.2 MB/s (305–318) | +40.7% | **648.3 MB/s (617–649)** | 422.8 MB/s (396–438) | +53.3% | 7.90 / 18.14 ms |
| `hysteria2` | **201.6 MB/s (197–206)** | 203.1 MB/s (198–211) | -0.8% | **236.2 MB/s (232–239)** | 217.5 MB/s (213–228) | +8.6% | 6.85 / 8.21 ms |
| `snell-v6` | **323.9 MB/s (281–357)** | 250.4 MB/s (245–263) | +29.4% | **562.3 MB/s (538–598)** | 454.7 MB/s (443–458) | +23.7% | 7.12 / 8.91 ms |
