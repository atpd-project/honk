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
| `ss-aes256` | **646.1 MB/s (623–680)** | 476.3 MB/s (457–494) | +35.7% | **916.8 MB/s (825–1026)** | 814.1 MB/s (775–837) | +12.6% | 3.38 / 3.97 ms |
| `ss-chacha20` | **633.4 MB/s (620–642)** | 420.2 MB/s (399–449) | +50.7% | **791.7 MB/s (713–833)** | 743.0 MB/s (717–760) | +6.6% | 3.71 / 5.33 ms |
| `ss-2022` | **743.3 MB/s (719–750)** | 657.9 MB/s (620–697) | +13.0% | **1023.3 MB/s (851–1038)** | 926.0 MB/s (893–947) | +10.5% | 3.49 / 4.26 ms |
| `ss-2022-multi` | **776.3 MB/s (728–870)** | 676.4 MB/s (612–696) | +14.8% | **983.6 MB/s (932–1003)** | 953.5 MB/s (945–986) | +3.2% | 3.51 / 3.91 ms |
| `vless-plain` | **910.3 MB/s (890–955)** | 874.5 MB/s (849–899) | +4.1% | **1049.7 MB/s (1028–1070)** | 1039.7 MB/s (1033–1092) | +1.0% | 4.24 / 5.07 ms |
| `vless-tls-vision` | **628.0 MB/s (625–659)** | 523.2 MB/s (510–547) | +20.0% | **912.1 MB/s (872–953)** | 732.5 MB/s (523–781) | +24.5% | 4.48 / 8.15 ms |
| `vless-reality-vision` | **631.9 MB/s (603–642)** | 512.5 MB/s (509–555) | +23.3% | **896.1 MB/s (882–924)** | 702.7 MB/s (682–717) | +27.5% | 4.23 / 27.12 ms |
| `trojan-tls` | **667.8 MB/s (650–699)** | 508.7 MB/s (493–538) | +31.3% | **918.3 MB/s (873–944)** | 743.2 MB/s (725–777) | +23.6% | 4.55 / 10.27 ms |
| `hysteria2` | **374.1 MB/s (370–406)** | 381.4 MB/s (375–397) | -1.9% | **430.5 MB/s (420–441)** | 387.8 MB/s (381–402) | +11.0% | 3.96 / 4.31 ms |
| `snell-v6` | **517.8 MB/s (498–533)** | 380.9 MB/s (376–410) | +36.0% | **891.6 MB/s (861–915)** | 694.1 MB/s (631–712) | +28.4% | 3.96 / 5.25 ms |
