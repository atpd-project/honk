### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)

| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **honk-box (honk-netstack)** | 1744.49 | 1545.16 | 2424.99 | 0.066 / 0.091 | 33.46 |
| **sing-box (Go stack)** | 2077.33 | 1816.84 | 1677.52 | 0.064 / 0.095 | 69.04 |
| **sing-box (gVisor)** | 1846.36 | 1697.91 | 1672.83 | 0.073 / 0.164 | 69.14 |

**Delta (`honk` vs `sing-box` Go stack)**: 1s DL `-16.0%` | 4s DL `-15.0%` | 1s UL `+44.6%` | RTT p50 `+3.1%` | PeakMem `-51.5%`
