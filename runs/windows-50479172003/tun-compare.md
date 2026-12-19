### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)

| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **honk-box (honk-netstack)** | 1462.53 | 1497.68 | 1468.42 | 0.085 / 0.111 | 33.64 |
| **sing-box (Go stack)** | 1542.15 | 1495.45 | 1538.95 | 0.086 / 0.156 | 69.47 |
| **sing-box (gVisor)** | 1626.96 | 1407.44 | 1444.42 | 0.090 / 0.133 | 68.10 |

**Delta (`honk` vs `sing-box` Go stack)**: 1s DL `-5.2%` | 4s DL `+0.1%` | 1s UL `-4.6%` | RTT p50 `-1.2%` | PeakMem `-51.6%`
