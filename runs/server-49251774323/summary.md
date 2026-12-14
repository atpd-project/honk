## Unified `honk` Functional E2E & Stress Benchmark

- **Runner**: `INTEL(R) XEON(R) PLATINUM 8573C` (4 vCPU, 15.6 GiB RAM, Linux/x86_64) | **Tier**: `slow`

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
| `ss-aes256` | **508.8 MB/s (468–522)** | 398.6 MB/s (387–400) | +27.7% | **697.5 MB/s (646–767)** | 627.7 MB/s (614–633) | +11.1% | 5.66 / 5.98 ms |
| `ss-chacha20` | **431.9 MB/s (408–442)** | 330.0 MB/s (328–373) | +30.9% | **559.0 MB/s (538–569)** | 532.1 MB/s (513–547) | +5.1% | 5.28 / 6.96 ms |
| `ss-2022` | **511.5 MB/s (498–518)** | 508.5 MB/s (493–523) | +0.6% | **719.1 MB/s (649–749)** | 675.3 MB/s (629–699) | +6.5% | 4.91 / 6.84 ms |
| `ss-2022-multi` | **511.4 MB/s (490–520)** | 510.2 MB/s (473–531) | +0.3% | **712.3 MB/s (704–718)** | 698.2 MB/s (648–718) | +2.0% | 5.61 / 6.42 ms |
| `vless-plain` | **652.9 MB/s (546–664)** | 602.8 MB/s (597–611) | +8.3% | **804.4 MB/s (766–846)** | 755.3 MB/s (693–762) | +6.5% | 5.23 / 7.00 ms |
| `vless-tls-vision` | **535.8 MB/s (528–570)** | 410.6 MB/s (400–412) | +30.5% | **684.9 MB/s (648–723)** | 582.5 MB/s (576–590) | +17.6% | 7.01 / 12.83 ms |
| `vless-reality-vision` | **522.7 MB/s (472–544)** | 393.6 MB/s (391–403) | +32.8% | **666.2 MB/s (634–694)** | 579.2 MB/s (558–611) | +15.0% | 6.37 / 37.41 ms |
| `trojan-tls` | **523.1 MB/s (466–531)** | 435.3 MB/s (419–455) | +20.2% | **702.5 MB/s (645–723)** | 607.3 MB/s (565–624) | +15.7% | 7.56 / 9.31 ms |
| `hysteria2` | **277.5 MB/s (273–289)** | 270.7 MB/s (259–275) | +2.5% | **330.5 MB/s (318–332)** | 287.0 MB/s (221–293) | +15.2% | 5.24 / 8.42 ms |
| `snell-v6` | **435.0 MB/s (420–468)** | 362.7 MB/s (346–369) | +19.9% | **642.0 MB/s (607–687)** | 569.2 MB/s (557–609) | +12.8% | 7.19 / 6.34 ms |
