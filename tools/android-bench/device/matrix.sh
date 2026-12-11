#!/system/bin/sh
set -eu
[ "$(id -u)" = 0 ] || exit 31
origin_ns=$(readlink /proc/self/ns/net)
base=$(cd "$(dirname "$0")" && pwd -P); name=$(basename "$base"); cg="/sys/fs/cgroup/$name"
export base cg origin_ns honk_bin sb_bin shoes_bin plan samples bulkms burstms

unshare -n sh -s <<'BENCH'
set -eu
ulimit -n 65536 2>/dev/null || true
sysctl -w net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="10000 65000" net.core.somaxconn=4096 net.ipv4.tcp_max_syn_backlog=4096 >/dev/null 2>&1 || true
ours=$(readlink /proc/self/ns/net)
[ "$ours" != "$origin_ns" ] || exit 34
[ ! -e "$cg" ] || exit 35
mkdir "$cg"

peer=''; tgt=''; srv4=''; srv6=''; shoes_pid=''; httpd_pid=''; proc=''
cleanup(){
  set +e
  for p in "$proc" "$shoes_pid" "$httpd_pid" "$srv4" "$srv6" "$tgt" "$peer"; do [ -z "$p" ] || kill "$p" 2>/dev/null; done
  for p in "$proc" "$shoes_pid" "$httpd_pid" "$srv4" "$srv6" "$tgt" "$peer"; do [ -z "$p" ] || wait "$p" 2>/dev/null; done
  rmdir "$cg" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 91' 1 2 15

unshare -n sleep 7200 & peer=$!
unshare -n sleep 7200 & tgt=$!
for k in $(seq 25); do pns=$(readlink /proc/$peer/ns/net || :); tns=$(readlink /proc/$tgt/ns/net || :); [ -n "$pns" ] && [ -n "$tns" ] && [ "$pns" != "$ours" ] && [ "$tns" != "$ours" ] && break; sleep 0.04; done
[ "$pns" != "$origin_ns" ] && [ "$pns" != "$ours" ] && [ "$tns" != "$ours" ] && [ "$tns" != "$pns" ] || exit 36

ip link set lo up
ip link add cmpwan type veth peer name cmppeer
ip link set cmppeer netns "$peer"
ip link set cmpwan up
ip addr add 198.18.254.1/24 dev cmpwan
ip -6 addr add 2001:db8:feed::1/64 dev cmpwan nodad

peerdo(){ nsenter -t "$peer" -n -- "$@"; }
tgtdo(){ nsenter -t "$tgt" -n -- "$@"; }

peerdo ip link set lo up
peerdo ip link set cmppeer up
peerdo ip addr add 198.18.254.2/24 dev cmppeer
peerdo ip -6 addr add 2001:db8:feed::2/64 dev cmppeer nodad
peerdo ip link add p2t type veth peer name t2p
peerdo ip link set t2p netns "$tgt"
peerdo ip link set p2t up
peerdo ip addr add 198.18.254.5/32 dev p2t
peerdo ip -6 addr add 2001:db8:feed::5/128 dev p2t nodad
peerdo sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="10000 65000" net.core.somaxconn=4096 net.ipv4.tcp_max_syn_backlog=4096 >/dev/null 2>&1 || true

tgtdo ip link set lo up
tgtdo sysctl -w net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="10000 65000" net.core.somaxconn=4096 net.ipv4.tcp_max_syn_backlog=4096 >/dev/null 2>&1 || true
tgtdo ip link set t2p up
tgtdo ip addr add 198.18.254.6/32 dev t2p
tgtdo ip -6 addr add 2001:db8:feed::6/128 dev t2p nodad
for a in 120.196.165.7 8.8.8.8 203.0.113.77; do tgtdo ip addr add "$a/32" dev lo; done
for a in 2409:8057:2000::8 2001:4860:4860::8888 2001:db8:dead::77; do tgtdo ip -6 addr add "$a/128" dev lo nodad; done

peerdo ip -4 route add 198.18.254.6/32 dev p2t
peerdo ip -6 route add 2001:db8:feed::6/128 dev p2t
for a in 120.196.165.7 8.8.8.8 203.0.113.77; do peerdo ip -4 route add "$a/32" via 198.18.254.6 dev p2t src 198.18.254.5; done
for a in 2409:8057:2000::8 2001:4860:4860::8888 2001:db8:dead::77; do peerdo ip -6 route add "$a/128" via 2001:db8:feed::6 dev p2t src 2001:db8:feed::5; done

tgtdo ip -4 route add 198.18.254.5/32 dev t2p
tgtdo ip -4 route add default via 198.18.254.5 dev t2p
tgtdo ip -6 route add 2001:db8:feed::5/128 dev t2p
tgtdo ip -6 route add default via 2001:db8:feed::5 dev t2p

ip route add default via 198.18.254.2 dev cmpwan
ip -6 route add default via 2001:db8:feed::2 dev cmpwan
ip -4 route add table 1012 198.18.254.0/24 dev cmpwan scope link
ip -4 route add table 1012 default via 198.18.254.2 dev cmpwan
ip -6 route add table 1012 2001:db8:feed::/64 dev cmpwan
ip -6 route add table 1012 default via 2001:db8:feed::2 dev cmpwan
ip -4 rule add pref 31000 fwmark 0x0/0xffff iif lo lookup 1012
ip -6 rule add pref 31000 fwmark 0x0/0xffff iif lo lookup 1012

cat >"$base/bench.hosts" <<'HOSTS'
probe.audit.test 203.0.113.19 2001:db8:100::19
HOSTS

mkdir -p "$base/www"
cat >"$base/www/snell_sub.yaml" <<'SUB'
proxies:
  - name: snell_node
    type: snell
    server: 198.18.254.2
    port: 14433
    psk: honk-snell-v6-bench-psk
    version: 6
    mode: default
    reuse: false
SUB

cat >"$base/shoes_upstream.yaml" <<YAML
- address: "198.18.254.2:14431"
  transport: tcp
  protocol:
    type: tls
    sni_targets:
      bench.internal:
        cert: "$base/bench.crt"
        key: "$base/bench.key"
        protocol:
          type: vless
          user_id: "00000000-0000-4000-8000-000000000001"
          udp_enabled: true
  rules:
    - mask: 0.0.0.0/0
      action: allow
      client_chain: direct
    - mask: "::/0"
      action: allow
      client_chain: direct

- address: "198.18.254.2:14432"
  protocol:
    type: shadowsocks
    cipher: "aes-128-gcm"
    password: "honk-bench-ss-password"
    udp_enabled: true
  rules:
    - mask: 0.0.0.0/0
      action: allow
      client_chain: direct
    - mask: "::/0"
      action: allow
      client_chain: direct

- address: "198.18.254.2:14433"
  transport: tcp
  protocol:
    type: snell
    cipher: "aes-128-gcm"
    password: "honk-snell-v6-bench-psk"
    version: "v6"
    mode: "default"
    udp_enabled: true
  rules:
    - mask: 0.0.0.0/0
      action: allow
      client_chain: direct
    - mask: "::/0"
      action: allow
      client_chain: direct
- address: "198.18.254.2:14434"
  transport: tcp
  protocol:
    type: tls
    sni_targets:
      bench.internal:
        cert: "$base/bench.crt"
        key: "$base/bench.key"
        protocol:
          type: vless
          user_id: "00000000-0000-4000-8000-000000000001"
          vision: true
          udp_enabled: true
  rules:
    - mask: 0.0.0.0/0
      action: allow
      client_chain: direct
    - mask: "::/0"
      action: allow
      client_chain: direct

- address: "198.18.254.2:14435"
  transport: quic
  protocol:
    type: hysteria2
    password: "honk-bench-hy2-password"
    udp_enabled: true
  quic_settings:
    cert: "$base/bench.crt"
    key: "$base/bench.key"
    alpn_protocols: h3
  rules:
    - mask: 0.0.0.0/0
      action: allow
      client_chain: direct
    - mask: "::/0"
      action: allow
      client_chain: direct
YAML

nsenter -t "$tgt" -n -- taskset 20 "$base/measure" serve 4 0.0.0.0 >"$base/s4.log" 2>&1 & srv4=$!
nsenter -t "$tgt" -n -- taskset 20 "$base/measure" serve 6 :: >"$base/s6.log" 2>&1 & srv6=$!
nsenter -t "$peer" -n -- busybox httpd -f -p 198.18.254.2:18080 -h "$base/www" >"$base/httpd.log" 2>&1 & httpd_pid=$!
nsenter -t "$peer" -n -- taskset 40 "$shoes_bin" "$base/shoes_upstream.yaml" >"$base/shoes.log" 2>&1 & shoes_pid=$!

sleep 0.3
if ! grep -q READY "$base/s4.log" || ! grep -q READY "$base/s6.log"; then cat "$base/s4.log" "$base/s6.log"; exit 37; fi
ok_shoes=0
for k in $(seq 40); do
  kill -0 "$shoes_pid" 2>/dev/null || break
  if grep -q "Servers ready" "$base/shoes.log" 2>/dev/null; then ok_shoes=1; break; fi
  sleep 0.05
done
if [ "$ok_shoes" != 1 ]; then echo "FAIL_SHOES_START"; tail -20 "$base/shoes.log" 2>/dev/null || :; exit 38; fi

client(){ sh -c 'echo $$ > "$1/cgroup.procs" || exit 50; shift; exec taskset 10 "$@"' child "$cg" "$base/measure" "$@"; }

start_honk(){
  mode="$1"
  rm -rf "$base/data_$mode" && mkdir -p "$base/data_$mode"
  case "$mode" in
    honk_vless_tls)
      node_block="node {
    vless_node: 'vless://00000000-0000-4000-8000-000000000001@198.18.254.2:14431?security=tls&sni=bench.internal&allowInsecure=1#vless_node'
}"
      ;;
    honk_vless_vision)
      node_block="node {
    vless_vision_node: 'vless://00000000-0000-4000-8000-000000000001@198.18.254.2:14434?security=tls&sni=bench.internal&flow=xtls-rprx-vision&allowInsecure=1#vless_vision_node'
}"
      ;;
    honk_hy2)
      node_block="node {
    hy2_node: 'hysteria2://honk-bench-hy2-password@198.18.254.2:14435?sni=bench.internal&insecure=1#hy2_node'
}"
      ;;
    honk_ss_aead)
      node_block="node {
    ss_node: 'ss://YWVzLTEyOC1nY206aG9uay1iZW5jaC1zcy1wYXNzd29yZA==@198.18.254.2:14432#ss_node'
}"
      ;;
    honk_snell_v6)
      node_block="subscription {
    snell_sub: 'http://198.18.254.2:18080/snell_sub.yaml' {
        cache: false
        route: direct
    }
}"
      ;;
    *) exit 36;;
  esac
  cat >"$base/honk.dae" <<CFG
global {
    wan_interface: cmpwan
    log_level: info
    data_dir: '$base/data_$mode'
    dial_mode: ip
    allow_insecure: true
    auto_config_kernel_parameter: true
    nfqueue_enable: false
    udp_warm_node_count: 0
    preconnect_node_count: 0
    tcp_check_url: 'http://198.18.254.2:18080/snell_sub.yaml'
    tcp_check_http_method: HEAD
    udp_check_dns: '8.8.8.8:53'
    check_interval: 300s
    check_tolerance: 30ms
}

$node_block

group {
    proxy {
        policy: fixed(0)
    }
}

dns {
    use_host: '$base/bench.hosts'
    upstream {
        peer_dns: 'udp://8.8.8.8:53'
    }
    routing {
        request {
            fallback: peer_dns
        }
        response {
            fallback: accept
        }
    }
}

routing {
    dip(198.18.254.2/32, 2001:db8:feed::2/128) -> direct(must)
    dip(120.196.165.7/32, 2409:8057:2000::8/128) -> direct
    dip(203.0.113.77/32, 2001:db8:dead::77/128) -> block
    dip(8.8.8.8/32, 2001:4860:4860::8888/128) -> proxy
    fallback: direct
}
CFG
  taskset 0c "$honk_bin" -c "$base/honk.dae" >"$base/engine.log" 2>&1 & proc=$!
  ok=0
  for k in $(seq 120); do
    kill -0 "$proc" 2>/dev/null || break
    if grep -q 'honk-core is running\.' "$base/engine.log" 2>/dev/null; then ok=1; break; fi
    sleep 0.05
  done
  if [ "$ok" != 1 ]; then echo "START_FAILURE $mode"; tail -10 "$base/engine.log" 2>/dev/null || :; return 1; fi
}

start_singbox(){
  mode="$1"
  case "$mode" in
    sb_vless_tls)
      proxy_ob='{"type":"vless","tag":"proxy","server":"198.18.254.2","server_port":14431,"uuid":"00000000-0000-4000-8000-000000000001","tls":{"enabled":true,"server_name":"bench.internal","insecure":true}}'
      ;;
    sb_vless_vision)
      proxy_ob='{"type":"vless","tag":"proxy","server":"198.18.254.2","server_port":14434,"uuid":"00000000-0000-4000-8000-000000000001","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"bench.internal","insecure":true}}'
      ;;
    sb_hy2)
      proxy_ob='{"type":"hysteria2","tag":"proxy","server":"198.18.254.2","server_port":14435,"password":"honk-bench-hy2-password","tls":{"enabled":true,"server_name":"bench.internal","insecure":true}}'
      ;;
    sb_ss_aead)
      proxy_ob='{"type":"shadowsocks","tag":"proxy","server":"198.18.254.2","server_port":14432,"method":"aes-128-gcm","password":"honk-bench-ss-password"}'
      ;;
    sb_snell_v6)
      proxy_ob='{"type":"snell","tag":"proxy","server":"198.18.254.2","server_port":14433,"version":6,"psk":"honk-snell-v6-bench-psk","mode":"default","reuse":false}'
      ;;
    *) exit 36;;
  esac
  cat >"$base/sb.json" <<CFG
{
  "log": {"level": "info"},
  "dns": {
    "servers": [{"type": "hosts", "tag": "lab", "predefined": {"probe.audit.test": ["203.0.113.19", "2001:db8:100::19"]}}],
    "final": "lab",
    "disable_cache": true
  },
  "inbounds": [{
    "type": "ebpf",
    "tag": "bench-in",
    "local": {
      "enabled": true,
      "ipv6": true,
      "data_plane": "socket_assign",
      "dns_mode": "hijack",
      "bypass_private_address": false
    },
    "shared": {"enabled": false}
  }],
  "outbounds": [
    $proxy_ob,
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "auto_detect_interface": true,
    "rules": [
      {"port": 53, "action": "hijack-dns"},
      {"ip_cidr": ["198.18.254.2/32", "2001:db8:feed::2/128", "120.196.165.7/32", "2409:8057:2000::8/128"], "outbound": "direct"},
      {"ip_cidr": ["8.8.8.8/32", "2001:4860:4860::8888/128"], "outbound": "proxy"},
      {"action": "reject", "no_drop": true}
    ]
  }
}
CFG
  taskset 0c "$sb_bin" run -D "$base" -c "$base/sb.json" >"$base/engine.log" 2>&1 & proc=$!
  ok=0
  for k in $(seq 90); do
    kill -0 "$proc" 2>/dev/null || break
    if grep -q 'sing-box started' "$base/engine.log" 2>/dev/null; then ok=1; break; fi
    sleep 0.07
  done
  if [ "$ok" != 1 ]; then echo "START_FAILURE $mode"; tail -10 "$base/engine.log" 2>/dev/null || :; return 1; fi
}

startcore(){
  mode="$1"; proc=''
  case "$mode" in
    base) return;;
    honk_*) start_honk "$mode";;
    sb_*)   start_singbox "$mode";;
    *) exit 36;;
  esac
  sleep 0.25
}

stopcore(){
  if [ -n "$proc" ]; then
    kill "$proc" 2>/dev/null || :
    wait "$proc" 2>/dev/null || :
    proc=''
  fi
}

phase(){
  round=$1; mode=$2
  temp=$(cat /sys/class/power_supply/battery/temp)
  if [ "$temp" -ge 425 ]; then sleep 15; fi
  echo "PHASE $round $mode $(cat /sys/class/power_supply/battery/temp)"
  startcore "$mode"
  ready=0
  for try in 1 2 3 4 5; do if client gates "$mode"; then ready=1; break; fi; sleep .35; done
  if [ "$ready" != 1 ]; then echo "GATE_FAILURE $mode"; tail -8 "$base/engine.log" "$base/shoes.log" 2>/dev/null || :; return 1; fi
  core=0
  if [ -n "$proc" ]; then
    core=$proc
    awk '/^Pss:/{print "PSS_KB",$2}' "/proc/$core/smaps_rollup"
  fi
  if [ $((round%2)) = 0 ]; then families='6 4'; else families='4 6'; fi
  for f in $families; do
    if [ "$f" = 4 ]; then BENCH_PEER=$srv4; else BENCH_PEER=$srv6; fi; export BENCH_PEER
    for flow in $(if [ $((round%2)) = 0 ]; then echo 'dns relay bypass'; else echo 'bypass relay dns'; fi); do
      client bench "$mode" "$round" "$f" "$core" "$samples" "$bulkms" "$flow"
    done
    client extended "$mode" "$round" "$f" "$core" "$burstms"
  done
  stopcore
  echo PHASE_DONE "$round" "$mode"
}

while read -r r m; do [ -z "$r" ] || phase "$r" "$m"; done < "$plan"
echo RUN_COMPLETE
BENCH
