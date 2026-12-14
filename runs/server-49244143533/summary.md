## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 7763 64-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **432.8 MB/s (428–438)** | 280.0 MB/s (264–302) | +54.5% | **644.0 MB/s (567–689)** | 472.3 MB/s (463–500) | +36.3% | 8.55 / 7.26 ms |
| `ss-chacha20` | **424.5 MB/s (382–436)** | 278.9 MB/s (264–285) | +52.2% | **560.1 MB/s (503–572)** | 436.8 MB/s (431–465) | +28.2% | 5.35 / 5.96 ms |
| `ss-2022` | **530.7 MB/s (501–536)** | 429.2 MB/s (426–468) | +23.6% | **668.4 MB/s (610–708)** | 620.7 MB/s (597–639) | +7.7% | 6.01 / 7.63 ms |
| `ss-2022-multi` | **503.1 MB/s (484–526)** | 430.3 MB/s (416–443) | +16.9% | **654.6 MB/s (610–676)** | 614.1 MB/s (587–647) | +6.6% | 6.58 / 6.04 ms |
| `vless-plain` | **640.5 MB/s (614–658)** | 576.9 MB/s (567–585) | +11.0% | **744.7 MB/s (613–791)** | 718.2 MB/s (688–761) | +3.7% | 6.12 / 7.66 ms |
| `vless-tls-vision` | **378.7 MB/s (375–398)** | 317.6 MB/s (290–326) | +19.2% | **623.8 MB/s (584–633)** | 473.1 MB/s (452–485) | +31.8% | 8.86 / 16.32 ms |
| `vless-reality-vision` | **397.2 MB/s (368–413)** | 295.4 MB/s (283–309) | +34.5% | **588.1 MB/s (577–619)** | 461.7 MB/s (441–483) | +27.4% | 9.65 / 40.13 ms |
| `trojan-tls` | **399.0 MB/s (331–459)** | 328.6 MB/s (310–367) | +21.4% | **610.4 MB/s (589–640)** | 480.7 MB/s (458–502) | +27.0% | 6.77 / 17.40 ms |
| `hysteria2` | **203.4 MB/s (199–208)** | 206.2 MB/s (200–210) | -1.4% | **235.7 MB/s (235–239)** | 213.4 MB/s (213–221) | +10.5% | 7.36 / 9.09 ms |
| `snell-v6` | **324.3 MB/s (273–333)** | 245.4 MB/s (221–266) | +32.2% | **549.4 MB/s (541–584)** | 438.3 MB/s (428–464) | +25.3% | 7.99 / 8.38 ms |
