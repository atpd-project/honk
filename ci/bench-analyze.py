#!/usr/bin/env python3
"""Zero-dependency benchmark report analyzer for honk-box.

Supports:
  - bench-server `report.json` (honk vs sing-box / shoes / concord)
  - stress-compare `stress-report.json` (soft-router scenario matrix)

Usage:
  python3 ci/bench-analyze.py report.json
  python3 ci/bench-analyze.py new.json --baseline old.json
  python3 ci/bench-analyze.py report.json --fail-on-invalid --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _pct_delta(a: float, b: float) -> float | None:
    if b == 0:
        return None
    return (a - b) / b * 100.0


def _index_server_section(section: Any) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if isinstance(section, dict):
        for k, v in section.items():
            if isinstance(v, dict):
                out[k] = v
    elif isinstance(section, list):
        for v in section:
            if isinstance(v, dict) and v.get("name"):
                key = str(v["name"]).rsplit("/", 1)[-1]
                out[key] = v
    return out


def _ranges_overlap(a_lo: Any, a_hi: Any, b_lo: Any, b_hi: Any) -> bool:
    if not all(isinstance(x, (int, float)) for x in (a_lo, a_hi, b_lo, b_hi)):
        return False
    return float(a_hi) >= float(b_lo) and float(b_hi) >= float(a_lo)


def _classify_server_lag(
    metric: str,
    honk: dict[str, Any],
    peer: dict[str, Any],
    delta_pct: float,
) -> tuple[str, str]:
    """Return (category, brief_reason)."""
    if metric == "p50":
        return ("LATENCY-ONLY", "tail/first-request p50 higher than peer")

    lo_k = "single_min_mbs" if metric == "1s" else "par4_min_mbs"
    hi_k = "single_max_mbs" if metric == "1s" else "par4_max_mbs"
    overlap = _ranges_overlap(honk.get(lo_k), honk.get(hi_k), peer.get(lo_k), peer.get(hi_k))

    h_cpu = honk.get("par4_cpu_ms_per_mb_client")
    p_cpu = peer.get("par4_cpu_ms_per_mb_client")
    h_scpu = honk.get("par4_cpu_ms_per_mb_server")
    p_scpu = peer.get("par4_cpu_ms_per_mb_server")

    if isinstance(h_cpu, (int, float)) and isinstance(p_cpu, (int, float)) and p_cpu > 0:
        cpu_ratio = h_cpu / p_cpu
        if cpu_ratio > 1.15:
            return ("CPU-BOUND(client)", f"client CPU/MB {h_cpu:.3f} vs {p_cpu:.3f} ({cpu_ratio:.2f}x)")
        if cpu_ratio < 0.90:
            if abs(delta_pct) <= 6.0 and overlap:
                return ("NOISE/LOW-CPU", f"ranges overlap; client CPU/MB {h_cpu:.3f} vs {p_cpu:.3f}")
            return (
                "WINDOW/PACING-BOUND",
                f"lower client CPU/MB ({h_cpu:.3f} vs {p_cpu:.3f}); check flow control/cwnd/MTU/buffers",
            )

    if isinstance(h_scpu, (int, float)) and isinstance(p_scpu, (int, float)) and p_scpu > 0:
        sratio = h_scpu / p_scpu
        if sratio > 1.15:
            return ("CPU-BOUND(server)", f"server CPU/MB {h_scpu:.3f} vs {p_scpu:.3f} ({sratio:.2f}x)")

    if abs(delta_pct) <= 6.0 and overlap:
        return ("NOISE/OVERLAP", "min-max ranges overlap within 6%")

    return ("THROUGHPUT-GAP", "investigate hot path / syscall / framing overhead")


def analyze_bench_server(
    data: dict[str, Any],
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    commit = str(data.get("commit", "unknown"))[:8]
    runner = data.get("runner", {})
    cpu = runner.get("cpu_short") or runner.get("cpu") or "unknown"
    cores = runner.get("cores", "?")

    anomalies: list[str] = []
    func = data.get("functional", [])
    if isinstance(func, list):
        failed = [x.get("case", "?") for x in func if isinstance(x, dict) and x.get("status") != "PASS"]
        if failed:
            anomalies.append(f"functional failures ({len(failed)}): {', '.join(failed)}")

    hs = _index_server_section(data.get("honk_server"))
    if not hs:
        anomalies.append("missing or empty `honk_server` section")
    else:
        zero_srv = [k for k, v in hs.items() if v.get("par4_cores_server") == 0]
        if len(zero_srv) == len(hs):
            anomalies.append(
                f"INVALID RUN: all {len(hs)} protocols have par4_cores_server == 0.0 "
                "(likely direct/bypass fail-open bug, proxy server was not traversed)"
            )
        elif zero_srv:
            anomalies.append(f"par4_cores_server == 0.0 for: {', '.join(zero_srv)}")

    comparisons = [
        ("sing-box↔sing-box", "singbox_server"),
        ("shoes-server", "shoes_server"),
        ("concord-client", "concord_client"),
        ("sing-box-client", "singbox_on_honk_client"),
    ]

    trailing: list[dict[str, Any]] = []
    for label, sec_key in comparisons:
        peer_sec = _index_server_section(data.get(sec_key))
        for proto, hv in hs.items():
            pv = peer_sec.get(proto)
            if not pv:
                continue
            for mkey, field, lower_is_better in (
                ("1s", "single_mbs", False),
                ("4s", "par4_mbs", False),
                ("p50", "p50_ms", True),
            ):
                a = hv.get(field)
                b = pv.get(field)
                if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
                    continue
                is_lag = (a > b) if lower_is_better else (a < b)
                if not is_lag:
                    continue
                d_pct = _pct_delta(float(a), float(b))
                if d_pct is None:
                    continue
                cat, reason = _classify_server_lag(mkey, hv, pv, d_pct)
                trailing.append({
                    "vs": label,
                    "protocol": proto,
                    "metric": mkey,
                    "honk": round(float(a), 2),
                    "peer": round(float(b), 2),
                    "delta_pct": round(d_pct, 2),
                    "unit": "ms" if lower_is_better else "MB/s",
                    "category": cat,
                    "reason": reason,
                    "honk_cpu_ms_per_mb": hv.get("par4_cpu_ms_per_mb_client"),
                    "peer_cpu_ms_per_mb": pv.get("par4_cpu_ms_per_mb_client"),
                })

    trailing.sort(key=lambda r: (0 if r["metric"] != "p50" else 1, -abs(r["delta_pct"])))

    diffs: list[dict[str, Any]] = []
    if baseline:
        b_hs = _index_server_section(baseline.get("honk_server"))
        for label, sec_key in comparisons:
            cur_p = _index_server_section(data.get(sec_key))
            old_p = _index_server_section(baseline.get(sec_key))
            for proto in sorted(set(hs) & set(b_hs)):
                if proto not in cur_p or proto not in old_p:
                    continue
                for mkey, field in (("1s", "single_mbs"), ("4s", "par4_mbs")):
                    ca, cb = hs[proto].get(field), cur_p[proto].get(field)
                    oa, ob = b_hs[proto].get(field), old_p[proto].get(field)
                    if not all(isinstance(x, (int, float)) for x in (ca, cb, oa, ob)):
                        continue
                    cur_d = _pct_delta(float(ca), float(cb))
                    old_d = _pct_delta(float(oa), float(ob))
                    if cur_d is None or old_d is None:
                        continue
                    swing = cur_d - old_d
                    if abs(swing) >= 5.0:
                        diffs.append({
                            "vs": label,
                            "protocol": proto,
                            "metric": mkey,
                            "old_delta_pct": round(old_d, 1),
                            "new_delta_pct": round(cur_d, 1),
                            "swing_pp": round(swing, 1),
                        })
        diffs.sort(key=lambda r: r["swing_pp"])

    cpu_hotspots = sorted(
        (
            {
                "protocol": p,
                "client_cores": v.get("par4_cores_client"),
                "server_cores": v.get("par4_cores_server"),
                "client_cpu_ms_per_mb": v.get("par4_cpu_ms_per_mb_client"),
                "server_cpu_ms_per_mb": v.get("par4_cpu_ms_per_mb_server"),
                "par4_mbs": round(float(v.get("par4_mbs", 0.0)), 1),
            }
            for p, v in hs.items()
            if isinstance(v.get("par4_cpu_ms_per_mb_client"), (int, float))
        ),
        key=lambda x: -(x["client_cpu_ms_per_mb"] or 0.0),
    )

    return {
        "kind": "bench-server",
        "commit": commit,
        "runner": f"{cpu} ({cores} vCPU)",
        "protocols": len(hs),
        "valid": bool(hs) and not any(a.startswith("INVALID RUN") for a in anomalies),
        "anomalies": anomalies,
        "trailing": trailing,
        "cpu_hotspots": cpu_hotspots[:8],
        "baseline_commit": str(baseline.get("commit", ""))[:8] if baseline else None,
        "baseline_diffs": diffs,
    }


def analyze_stress_compare(
    data: dict[str, Any],
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw_sc = data.get("scenarios", [])
    by_name: dict[str, dict[str, Any]] = {}
    anomalies: list[str] = []
    if isinstance(raw_sc, list):
        for s in raw_sc:
            if isinstance(s, dict) and s.get("name"):
                by_name[s["name"]] = s
                gbps = s.get("tcp_8stream", {}).get("gbps")
                if not isinstance(gbps, (int, float)) or gbps <= 0:
                    anomalies.append(f"scenario `{s['name']}` has missing/zero tcp_8stream.gbps")

    trailing: list[dict[str, Any]] = []
    honk_scenarios = {k: v for k, v in by_name.items() if k.startswith("honk_") and not k.startswith("honk_shoes_")}
    for hname, hv in sorted(honk_scenarios.items()):
        slug = hname.removeprefix("honk_")
        for peer_prefix, plabel in (
            ("singbox_ebpf_", "sing-box-ebpf"),
            ("singbox_tun_go_", "sing-box-tun-go"),
            ("concord_tproxy_", "concord-tproxy"),
            ("concord_tun_system_", "concord-tun"),
            ("meow_tproxy_", "meow-tproxy"),
            ("meow_tun_system_", "meow-tun"),
            ("honk_shoes_", "shoes-server"),
        ):
            pv = by_name.get(f"{peer_prefix}{slug}")
            if not pv:
                continue
            for mlabel, getter, lower_is_better, unit in (
                ("tcp_8s", lambda r: r.get("tcp_8stream", {}).get("gbps"), False, "Gbps"),
                ("http_ka", lambda r: r.get("http_keepalive", {}).get("rps"), False, "RPS"),
                ("hwm", lambda r: r.get("overall_peak_hwm_mib"), True, "MiB"),
            ):
                a, b = getter(hv), getter(pv)
                if not isinstance(a, (int, float)) or not isinstance(b, (int, float)) or b == 0:
                    continue
                is_lag = (a > b) if lower_is_better else (a < b)
                if not is_lag:
                    continue
                d_pct = _pct_delta(float(a), float(b))
                if d_pct is None:
                    continue
                reason = "compare CPU cores & profile"
                if mlabel == "hwm":
                    sh = hv.get("startup_hwm_mib")
                    sr = hv.get("steady_rss_mib")
                    if isinstance(sh, (int, float)) and isinstance(sr, (int, float)):
                        reason = f"startup HWM {sh:.1f} MiB, steady RSS {sr:.1f} MiB"
                trailing.append({
                    "vs": plabel,
                    "protocol": slug,
                    "metric": mlabel,
                    "honk": round(float(a), 2),
                    "peer": round(float(b), 2),
                    "delta_pct": round(d_pct, 2),
                    "unit": unit,
                    "category": "MEM-OVERHEAD" if mlabel == "hwm" else "THROUGHPUT-GAP",
                    "reason": reason,
                })

    trailing.sort(key=lambda r: -abs(r["delta_pct"]))
    diffs: list[dict[str, Any]] = []
    if baseline and isinstance(baseline.get("scenarios"), list):
        old_map = {s["name"]: s for s in baseline["scenarios"] if isinstance(s, dict) and s.get("name")}
        for name, cur in sorted(honk_scenarios.items()):
            old = old_map.get(name)
            if not old:
                continue
            cg, og = cur.get("tcp_8stream", {}).get("gbps"), old.get("tcp_8stream", {}).get("gbps")
            if isinstance(cg, (int, float)) and isinstance(og, (int, float)) and og > 0:
                dp = _pct_delta(float(cg), float(og))
                if dp is not None and abs(dp) >= 5.0:
                    diffs.append({
                        "vs": "baseline",
                        "protocol": name,
                        "metric": "tcp_8s",
                        "old_delta_pct": round(float(og), 2),
                        "new_delta_pct": round(float(cg), 2),
                        "swing_pp": round(dp, 1),
                    })
        diffs.sort(key=lambda r: r["swing_pp"])

    return {
        "kind": "stress-compare",
        "commit": str(data.get("commit", "unknown"))[:8],
        "runner": data.get("runner", {}).get("cpu_short") or data.get("host", "unknown"),
        "protocols": len(honk_scenarios),
        "valid": len(anomalies) == 0,
        "anomalies": anomalies,
        "trailing": trailing,
        "cpu_hotspots": [],
        "baseline_commit": str(baseline.get("commit", ""))[:8] if baseline else None,
        "baseline_diffs": diffs,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"## Bench Analysis (`{report['kind']}` · `{report['commit']}` · {report['runner']})",
        "",
        f"- **Validity**: {'**PASS**' if report['valid'] else '**INVALID**'} ({report['protocols']} protocols)",
    ]
    if report["anomalies"]:
        lines.append("- **Anomalies**:")
        for a in report["anomalies"]:
            lines.append(f"  - **{a}**")

    lines += ["", f"### Trailing Metrics ({len(report['trailing'])})", ""]
    if not report["trailing"]:
        lines.append("- None — 0 trailing metrics.")
    else:
        lines += [
            "| Protocol | vs | Metric | `honk` | Peer | Δ | Diagnosis |",
            "| :--- | :--- | :---: | ---: | ---: | ---: | :--- |",
        ]
        for r in report["trailing"]:
            lines.append(
                f"| **`{r['protocol']}`** | {r['vs']} | **`{r['metric']}`** "
                f"| **`{r['honk']} {r['unit']}`** | {r['peer']} {r['unit']} "
                f"| **`{r['delta_pct']:+.1f}%`** | `{r['category']}` — {r['reason']} |"
            )

    if report["cpu_hotspots"]:
        lines += [
            "",
            "### Top Client CPU Cost (`par4_cpu_ms_per_mb_client`)",
            "",
            "| Protocol | 4s MB/s | Client Cores | Client ms/MB | Server Cores | Server ms/MB |",
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
        for h in report["cpu_hotspots"]:
            lines.append(
                f"| `{h['protocol']}` | {h['par4_mbs']} | {h['client_cores']} "
                f"| {h['client_cpu_ms_per_mb']} | {h['server_cores']} | {h['server_cpu_ms_per_mb']} |"
            )

    if report["baseline_commit"]:
        lines += [
            "",
            f"### Baseline Swings vs `{report['baseline_commit']}` (|Δ| >= 5%)",
            "",
        ]
        if not report["baseline_diffs"]:
            lines.append("- No major swings (>= 5%).")
        else:
            lines += [
                "| Protocol | vs | Metric | Baseline | Current | Swing |",
                "| :--- | :--- | :---: | ---: | ---: | ---: |",
            ]
            for d in report["baseline_diffs"]:
                mark = "**" if d["swing_pp"] < 0 else ""
                unit = "pp" if report["kind"] == "bench-server" else "%"
                lines.append(
                    f"| `{d['protocol']}` | {d['vs']} | `{d['metric']}` "
                    f"| {d['old_delta_pct']} | {d['new_delta_pct']} | {mark}{d['swing_pp']:+.1f}{unit}{mark} |"
                )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report", type=Path, help="Path to report.json or stress-report.json")
    ap.add_argument("--baseline", type=Path, default=None, help="Optional baseline report JSON to diff against")
    ap.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown")
    ap.add_argument("--out", type=Path, default=None, help="Write output to file instead of stdout")
    ap.add_argument("--fail-on-invalid", action="store_true", help="Exit 2 when report fails validity checks")
    args = ap.parse_args()

    data = json.loads(args.report.read_text(encoding="utf-8"))
    baseline = json.loads(args.baseline.read_text(encoding="utf-8")) if args.baseline else None

    if "scenarios" in data:
        analyzed = analyze_stress_compare(data, baseline)
    else:
        analyzed = analyze_bench_server(data, baseline)

    output = json.dumps(analyzed, indent=2, ensure_ascii=False) + "\n" if args.json else render_markdown(analyzed)
    if args.out:
        args.out.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    if args.fail_on_invalid and not analyzed["valid"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
