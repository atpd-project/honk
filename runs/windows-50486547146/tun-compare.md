### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)

| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **honk-box (honk-netstack)** | 1601.00 | 1517.67 | 1613.36 | 0.099 / 0.137 | 33.30 |
| **sing-box (Go stack)** | 1440.40 | 1414.32 | 1563.24 | 0.095 / 0.133 | 68.62 |
| **sing-box (gVisor)** | 1453.41 | 1358.39 | 1438.01 | 0.107 / 0.147 | 69.52 |

**Delta (`honk` vs `sing-box` Go stack)**: 1s DL `+11.1%` | 4s DL `+7.3%` | 1s UL `+3.2%` | RTT p50 `+4.2%` | PeakMem `-51.5%`
