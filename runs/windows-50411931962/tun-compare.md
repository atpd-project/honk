### Windows Wintun TUN Performance (`honk-box` vs `sing-box` Go stack, MTU 9000)

| Engine | 1-Stream DL (MB/s) | 4-Stream DL (MB/s) | 1-Stream UL (MB/s) | RTT p50 / p99 (ms) | Peak Working Set (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| **honk-box (honk-netstack)** | 736.97 | 762.61 | 1973.44 | 0.148 / 0.220 | 32.78 |
| **sing-box (Go stack)** | 1015.91 | 980.77 | 1220.57 | 0.153 / 0.243 | 74.60 |
| **sing-box (gVisor)** | 1174.22 | 867.99 | 1613.72 | 0.149 / 0.232 | 71.97 |

**Delta (`honk` vs `sing-box` Go stack)**: 1s DL `-27.5%` | 4s DL `-22.2%` | 1s UL `+61.7%` | RTT p50 `-3.3%` | PeakMem `-56.1%`
