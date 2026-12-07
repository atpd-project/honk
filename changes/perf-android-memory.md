Changed

- On Android, startup no longer parses the full kernel BTF in the preflight or the eBPF load when the embedded object needs no CO-RE relocation, which removes tens of MiB of short-lived allocations on phones.
- The kernel UDP receive trace parses the kernel BTF only when the kernel declares its `__skb_recv_udp` target, so ThinLTO kernels that rename it skip the parse.
- Geoip decoding reads each country code before its CIDRs, so building the traffic and DNS routers no longer allocates a list of every CIDR in geoip.dat (about 34 MB per router with the full v2fly asset).
- Geo assets are read straight into their shared buffer instead of being copied out of a temporary one, halving the load's peak (about 25 MB less with the full v2fly geoip.dat).
- Geosite entries are no longer copied per entry while the routers are built: decoded entries borrow from geosite.dat, expansion shares them, and regexes are compiled only into each matcher's `RegexSet` instead of first one by one (174 regexes in a common profile churned about 36 MB). An invalid geosite regex is still skipped with a warning, and asset validation still rejects it.
