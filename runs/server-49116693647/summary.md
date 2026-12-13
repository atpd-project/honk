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
| `mixed-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-aes256-udp` | **PASS** | SOCKS5 UDP echo verified |
| `ss-2022-udp` | **PASS** | SOCKS5 UDP echo verified |
| `vless-plain-udp` | **PASS** | SOCKS5 UDP echo verified |
| `trojan-tls-udp` | **PASS** | SOCKS5 UDP echo verified |
| `hysteria2-udp` | **PASS** | SOCKS5 UDP echo verified |
| `routing-block` | **PASS** | domain(suffix: blocked.invalid) rejected |
| `vless-reality-fallback` | **PASS** | unauthorized TLS spliced to fallback_dest |
| `shadowtls-v3-fallback` | **PASS** | unauthorized TLS spliced to handshake_dest |

### 2. Server Speed Comparison (`honk` vs `meow-rs` vs `sing-box`, unified `honk` client)

| Protocol | `honk` 1-Stream | `meow-rs` 1-Stream | `sing-box` 1-Stream | `honk` 4-Stream | `meow-rs` 4-Stream | `sing-box` 4-Stream | p50 (`honk` / `meow` / `sb`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ss-aes256` | **589.7 MB/s** | 573.1 MB/s | 533.3 MB/s | **786.3 MB/s** | 802.4 MB/s | 730.6 MB/s | 4.86 / 4.78 / 4.70 ms |
| `ss-chacha20` | **489.9 MB/s** | 463.8 MB/s | 470.3 MB/s | **714.0 MB/s** | 687.3 MB/s | 655.7 MB/s | 5.16 / 4.55 / 4.65 ms |
| `ss-2022` | **620.8 MB/s** | 588.3 MB/s | 622.2 MB/s | **774.2 MB/s** | 759.5 MB/s | 793.6 MB/s | 4.98 / 5.12 / 4.60 ms |
| `ss-2022-multi` | **625.4 MB/s** | - | 637.0 MB/s | **751.6 MB/s** | - | 798.4 MB/s | 5.79 / - / 6.12 ms |
| `vless-plain` | **589.1 MB/s** | - | 699.0 MB/s | **809.6 MB/s** | - | 814.4 MB/s | 4.55 / - / 5.63 ms |
| `vless-tls-vision` | **476.0 MB/s** | 515.9 MB/s | 474.9 MB/s | **696.4 MB/s** | 674.5 MB/s | 667.8 MB/s | 9.26 / 6.54 / 6.82 ms |
| `vless-reality-vision` | **603.5 MB/s** | 406.6 MB/s | - | **801.7 MB/s** | 546.5 MB/s | - | 6.91 / 122.95 / - ms |
| `trojan-tls` | **607.3 MB/s** | - | 527.6 MB/s | **793.2 MB/s** | - | 760.4 MB/s | 5.49 / - / 8.96 ms |
| `hysteria2` | **293.0 MB/s** | - | 316.8 MB/s | **521.1 MB/s** | - | 448.8 MB/s | 12.39 / - / 10.44 ms |
