### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)

| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **honk-box (honk-netstack)** | 1788.91 | 1913.00 | 3697.88 | 0.057 / 0.077 | 32.43 |
| **sing-box (Go stack)** | 1877.51 | 1881.32 | 1756.40 | 0.060 / 0.097 | 70.26 |
| **sing-box (gVisor)** | 2130.64 | 1848.34 | 1835.01 | 0.063 / 0.088 | 68.65 |

**Delta (`honk` vs `sing-box` Go stack)**: 1s DL `-4.7%` | 4s DL `+1.7%` | 1s UL `+110.5%` | RTT p50 `-5.0%` | PeakMem `-53.8%`
