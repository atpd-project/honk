## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `AMD EPYC 9V45 96-Core Processor` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `fast`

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
| `ss-aes256` | **648.2 MB/s (643–656)** | 447.5 MB/s (445–477) | +44.8% | **873.4 MB/s (745–950)** | 735.4 MB/s (732–747) | +18.8% | 3.73 / 4.89 ms |
| `ss-chacha20` | **626.6 MB/s (604–634)** | 429.4 MB/s (405–437) | +45.9% | **792.0 MB/s (728–804)** | 711.6 MB/s (703–757) | +11.3% | 3.59 / 4.80 ms |
| `ss-2022` | **657.5 MB/s (656–681)** | 632.8 MB/s (612–651) | +3.9% | **972.7 MB/s (896–1019)** | 871.2 MB/s (860–927) | +11.7% | 3.35 / 5.92 ms |
| `ss-2022-multi` | **784.3 MB/s (738–806)** | 651.0 MB/s (626–684) | +20.5% | **894.7 MB/s (879–956)** | 907.0 MB/s (852–919) | -1.4% | 3.51 / 4.40 ms |
| `vless-plain` | **878.6 MB/s (852–890)** | 822.4 MB/s (811–891) | +6.8% | **1016.2 MB/s (874–1052)** | 1021.0 MB/s (980–1070) | -0.5% | 3.09 / 4.72 ms |
| `vless-tls-vision` | **662.2 MB/s (637–667)** | 513.5 MB/s (480–518) | +29.0% | **853.6 MB/s (832–906)** | 741.2 MB/s (712–762) | +15.2% | 7.39 / 12.79 ms |
| `vless-reality-vision` | **614.8 MB/s (584–648)** | 487.0 MB/s (473–506) | +26.2% | **867.4 MB/s (848–900)** | 694.7 MB/s (665–702) | +24.9% | 5.43 / 28.04 ms |
| `trojan-tls` | **636.7 MB/s (603–658)** | 514.0 MB/s (492–586) | +23.9% | **879.5 MB/s (847–915)** | 725.4 MB/s (708–762) | +21.2% | 5.42 / 8.35 ms |
| `hysteria2` | **374.6 MB/s (367–426)** | 361.8 MB/s (339–365) | +3.5% | **420.7 MB/s (416–423)** | 381.4 MB/s (366–409) | +10.3% | 4.02 / 4.82 ms |
| `snell-v6` | **504.0 MB/s (469–519)** | 391.2 MB/s (364–420) | +28.8% | **816.6 MB/s (792–875)** | 650.7 MB/s (638–669) | +25.5% | 4.46 / 4.00 ms |
