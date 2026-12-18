# 全局配置参考

旧的顶层 `global` 对象和扁平 `vpn_*` 字段已移除。进程级设置现在位于与当前 `honk-config` schema 对应的三个 JSON 段中：

- **`log`**（`LogConfig`）— 日志级别、输出文件、时间戳和 RFC 5424 DNS syslog 审计。
- **`inbounds[type="ebpf"]`**（`EbpfInboundConfig`）— Linux 内核 eBPF 网关设置：接口、透明监听端口/mark、NFQUEUE 暂存、拨号模式以及嵌套的 `vpn_server_bypass`。
- **`experimental.runtime`**（`ExperimentalRuntimeConfig`）— 跨平台运行时调优：`data_dir`、订阅持久化、健康检查目标/间隔、超时、预热数量、拨号预算、关闭宽限和全局 TLS 分片。见 [experimental 参考](./experimental.md#runtime)。

旧 `.dae` DSL 解析器已移除；配置使用 JSON（见[配置指南](../configuration.md)）。

## 示例

```json
{
  "log": {
    "level": "info",
    "output": "honk.log",
    "timestamp": true
  },
  "inbounds": [
    {
      "type": "ebpf",
      "tag": "ebpf-in",
      "lan_interface": ["br0"],
      "wan_interface": ["auto"],
      "tproxy_port": 12345,
      "routing_mark": 0,
      "auto_config_kernel_parameter": true,
      "nfqueue_enable": true,
      "dial_mode": "domain++"
    }
  ],
  "experimental": {
    "runtime": {
      "data_dir": "/var/lib/honk",
      "udp_check_dns": ["dns.google:53", "8.8.8.8", "2001:4860:4860::8888"],
      "check_interval_secs": 30,
      "check_tolerance_ms": 50,
      "preconnect_node_count": 0
    }
  }
}
```

## `log` 字段

| 键 | 默认值 | 含义 |
| --- | --- | --- |
| `disabled` | `false` | 完全禁用日志（等价于 `level: "off"`）。 |
| `level` | `"info"` | 使用 `RUST_LOG` 语法的启动日志过滤器。`RUST_LOG` 环境变量和 `--debug` 优先级更高。 |
| `output` | `""` | 追加写入的日志文件路径。相对路径解析在 `experimental.runtime.data_dir` 下。 |
| `timestamp` | `true` | 在日志行中包含时间戳。 |
| `syslog_addr` | `""` | TCP syslog 目标地址（`ip:port`）。启用 `syslog_dns_enabled` 时必填。 |
| `syslog_dns_enabled` | `false` | 通过 RFC 5424 syslog 启用客户端 DNS 审计（需要 `dns-syslog` feature；见 [DNS 审计](../design/dns-syslog.md)）。 |
| `syslog_cee_enabled` | `false` | 在 syslog JSON 正文前加 `@cee: `。 |
| `syslog_hostname` | `""` | RFC 5424 发送方主机名（为空时启动时读取一次系统主机名）。 |
| `syslog_app_name` | `"honk"` | RFC 5424 APP-NAME（`1–48` 个不含空格的可打印 ASCII 字节）。 |

## `inbounds[type="ebpf"]` 字段

| 键 | 默认值 | 含义 |
| --- | --- | --- |
| `tag` | `"ebpf-in"` | 入站监听器标签。 |
| `tproxy_port` | `12345` | `daens` 中的 TCP/UDP 透明监听端口。修改需要重启。 |
| `tproxy_mark` | `134217728`（`0x08000000`） | 与已编译 eBPF 数据路径共享的固定 fwmark。 |
| `routing_mark` | `0`（生效值 `0x100`） | honk 发起的 socket 使用的进程级 `SO_MARK` 与精确数据路径绕过标记；见 [socket mark](#socket-mark)。 |
| `disable_waiting_network` | `false` | 兼容标记；未解析的 `auto` 接口保持待定，不阻塞启动。 |
| `lan_interface` | `[]` | 挂接 TC hook 拦截转发流量的 LAN 接口；见[网卡语义](#网卡语义)。 |
| `wan_interface` | `[]` | 挂接 TC hook 拦截本机发起 TCP/UDP 的 WAN 接口；见[网卡语义](#网卡语义)。 |
| `auto_config_kernel_parameter` | `false` | Linux 上的尽力而为 sysctl 配置开关（Android 上忽略）。 |
| `nfqueue_enable` | Linux: `true`; Android: `false` | 有歧义 LAN 转发 UDP 的首包保留 NFQUEUE 320 暂存。需要真实 eBPF 且修改需重启。 |
| `dial_mode` | `"domain"` | 目标域名发现模式：`ip`、`domain`、`domain+` 或 `domain++`；见[拨号模式](#拨号模式)。 |
| `vpn_server_bypass` | 省略（禁用） | 外部 VPN 服务端绕过对象；见 [VPN 服务端直连绕过](#vpn-服务端直连绕过)。 |

## VPN 服务端直连绕过

替代已移除的扁平字段 `vpn_server_ip`、`vpn_server_port`、`vpn_server_l4proto` 和 `vpn_interface_address`：

```json
{
  "inbounds": [
    {
      "type": "ebpf",
      "tag": "ebpf-in",
      "wan_interface": ["wlan0"],
      "vpn_server_bypass": {
        "enabled": true,
        "network": ["udp"],
        "ip_cidr": ["203.0.113.0/24"],
        "port": [500, 4500],
        "port_range": [],
        "vpn_interface_address": ["10.8.0.0/16"]
      }
    }
  ]
}
```

当 `enabled` 为 `true` 时，必填 `wan_interface`、`ip_cidr`（禁止 `/0`，最多 4096 项）以及至少一个 `port` 或 `port_range`（不能包含端口 `53`）。`network` 接受 `"tcp"` 和 `"udp"`（为空表示两者）。修改任意字段都需要重启。

## `experimental.runtime` 字段

跨平台运行时调优位于 `experimental.runtime`；完整字段表见 [experimental 参考](./experimental.md#runtime)。

### `udp_check_dns`

`experimental.runtime.udp_check_dns` 设置 UDP 健康检查和路由 UDP 恢复使用的显式 DNS 目标（见[出口存活](./groups.md#出口存活)）。裸 IPv4/IPv6、`[IPv6]` 和主机名默认使用端口 `53`；显式端口必须是 `1..=65535` 范围内的数字。省略时，普通节点与 CLI 探测使用 `["dns.google:53", "8.8.8.8", "2001:4860:4860::8888"]`，而路由 UDP 恢复要求显式配置列表。

## 数据目录与资源路径

`experimental.runtime.data_dir`（Linux 默认 `"/var/lib/honk"`，Android 默认 `"/data/adb/honk"`）是生成的状态（`<data_dir>/state/honk.db`）和相对运行时资源的进程级根目录。相对可写产物和依赖依次检查 `<data_dir>/<path>`、`/var/share/honk/<path>`，然后是旧的配置/工作目录。Geo 资源（`geosite.dat`、`geoip.dat`）依次搜索 `$DAE_LOCATION_ASSET`、`<data_dir>`、`/var/share/honk`、工作目录、honk share 目录和 dae share 目录。

## socket mark

`inbounds[type="ebpf"].routing_mark` 设为 `0`（或省略）时，保留历史生效标记 `0x100`。非零值会替换 `0x100`，而不是与之按位或。校验会拒绝保留位 `0xc8000000`（含 TPROXY 位 `0x08000000`）。该值是进程级的，修改需要重启。direct 规则的 mark 会覆盖该 direct 流的全局标记，见[策略路由 mark](./routing.md#策略路由-mark)。

## 关闭

设置 `experimental.runtime.shutdown_wait_connections: true` 后，普通关闭时会给已接受的连接最多五秒完成处理，然后再关闭并 join 剩余连接。它不会改变 reload 退役语义、销毁顺序（[启动与关闭](../design/control-plane.md#启动与关闭)）或原生 API 独立的 HTTP 宽限期。

## reload 健康检查与 TLS 模式

honk 在启动时捕获 `check_interval_secs`、首个 `tcp_check_url`、`tcp_check_http_method`（启用 HTTP 探测时）以及普通节点探测实际生效的 `udp_check_dns` 目标。SIGHUP reload 若改动其中任一生效值会被拒绝并保持当前配置。`check_tolerance_ms` 在 reload 时更新 URLTest 容差。

## 网卡语义

- 空 `lan_interface` 按字面处理：不安装 LAN TC hook，也不会用 `lo` 替代。
- `auto` 解析为主路由表中最低 metric 的 IPv4 默认路由接口（Android 上通过 IPv4 策略规则）。未解析的 `auto` 项保持待定，不会导致启动失败。
- 链路类型帧格式选择 `_l2`（Ethernet/bridge/bond/vlan/veth 等）或 `_l3`（`ARPHRD_NONE`、PPP、RAWIP、IPIP、IP6TNL、SIT、点对点 GRE）。`lo`、`vcan`、InfiniBand、`dae0`/`dae0peer` 和 VRF master 会被拒绝；拒绝不会导致启动失败，而是通过 `interface_binding` [降级](../reference/api.md#原生-api)上报。
- `IfaceWatcher` 协调链路、地址、路由和策略规则变化（外加 60 秒兜底 tick）。见[接口协调](../design/datapath.md#接口协调)。

## 拨号模式

| 模式 | 嗅探 | 域名校验 | 路由与拨号行为 |
| --- | --- | --- | --- |
| `ip` | 否 | 不适用 | 保持原始目标 IP；不嗅探也不重新执行路由。 |
| `domain` | 是 | 按目标 IP 校验 | 用校验过的名称重新执行路由；代理出站可按校验过的名称拨号。 |
| `domain+` | 是 | 否 | 保持初始 IP 规则决策；代理出站使用嗅探到的域名作为目标。 |
| `domain++` | 是 | 否 | 根据嗅探到的 SNI/Host 重新求值非保留路由决策。 |

## 相关文档

- [配置指南](../configuration.md)
- [Experimental 参考](./experimental.md)
- [DNS 参考](./dns.md)
- [路由参考](./routing.md)
- [NFQUEUE 设计](../design/nfqueue.md)
