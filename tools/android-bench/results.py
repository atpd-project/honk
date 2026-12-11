"""Benchmark output parsing and comparison for honk vs sing-box (eBPF) + shoes."""
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

MODES = ("base", "honk_vless_tls", "honk_vless_vision", "honk_ss_aead", "honk_snell_v6", "honk_hy2", "sb_vless_tls", "sb_vless_vision", "sb_ss_aead", "sb_snell_v6", "sb_hy2")
FAMILIES = ("4", "6")
LAST = ("RUN_COMPLETE", "DAILY_STATE_RESTORED")
MAIN_WORK = {
    "relay": ("tcp_new", "udp_new", "udp_connected", "udp_sendto", "tcp_bulk", "tcp_D_1", "tcp_U_4", "tcp_D_4", "udp_64_1000", "udp_1200_10000", "udp_1200_40000"),
    "bypass": ("tcp_new", "udp_new", "udp_connected", "udp_sendto", "tcp_bulk"),
    "dns": ("dns_tcp_new", "dns_udp_new"),
}
LKEY = {
    "main": ("main_phases", "measurements", "main_lifecycle"),
    "udp": ("directional_phases", None, "directional_lifecycle"),
}

def require(condition, msg):
    if not condition:
        raise ValueError(msg)

def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))

def store_json(path, obj):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1, allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(path)

def collect_suite(data, suite, lines, plan, profile):
    ph, main, one, dns, events = [], [], [], [], []
    phase = None
    for line in lines.splitlines():
        line = line.strip()
        if line.startswith("PHASE "):
            _, r, m, t = line.split()
            phase = {"round": int(r), "mode": m, "temp_c": int(t) / 10, "gates": False, "completed": False}
            ph.append(phase)
        elif line == "GATES_OK":
            phase["gates"] = True
        elif line.startswith("PHASE_DONE "):
            _, r, m = line.split()
            require((int(r), m) == (phase["round"], phase["mode"]), "phase mismatch")
            phase["completed"] = True
        elif line.startswith("PSS_KB "):
            phase["pss_kib"] = int(line.split()[1])
        elif line.startswith("panic: witness"):
            phase["readiness_failures_before_timing"] = phase.get("readiness_failures_before_timing", 0) + 1
        elif line.startswith("{"):
            main.append(json.loads(line))
        elif line.startswith("ONE "):
            one.append(json.loads(line[4:]))
        elif line.startswith("DNS_SOURCE "):
            _, m, r, f, pr, q, raw = line.split(" ", 6)
            dns.append(dict(mode=m, round=int(r), family=f, protocol=pr, rr=q, **json.loads(raw)))
        elif line in LAST:
            events.append(line)

    require([(p["round"], p["mode"]) for p in ph] == plan, "missing or out-of-order stages")
    require(all(p["gates"] and p["completed"] for p in ph), "incomplete route witness")
    require("RUN_COMPLETE" in events, "missing RUN_COMPLETE marker")

    def unique(rows, names, want):
        keys = [tuple(r[k] for k in names) for r in rows]
        require(len(keys) == len(set(keys)) and set(keys) == want, "missing or duplicate measurement")

    if suite == "udp":
        dur = 60 if profile == "smoke" else 360
        unique(one, ("round", "mode", "family", "direction", "Size", "Rate"),
               {(r, m, f, d, s, z) for r, m in plan for f in FAMILIES for d in ("up", "down") for s, z in [(64, 1000), (1200, 10000), (1200, 40000)]})
        unique(dns, ("round", "mode", "family", "protocol", "rr"),
               {(r, m, f, p, q) for r, m in plan for f in FAMILIES for p in ("udp", "tcp") for q in ("A", "AAAA")})
        for a in one:
            if not a.get("failure"):
                require(a["Sent"] == a["Rate"] * dur // 1000 and 0 <= a["received"] <= a["Sent"] and a["sender_ms"] > 0, "UDP accounting")
        for a in dns:
            require(sum(a[k] for k in ("core", "peer", "timeout", "other")) == 48, "DNS accounting")
        data["directional_udp"] = one
        data["dns_source"] = dns
    else:
        expect = {(r, m, f, t, w) for r, m in plan for f in FAMILIES for t, works in MAIN_WORK.items() for w in works}
        unique(main, ("round", "mode", "family", "traffic", "work"), expect)
        samples = 12 if profile == "smoke" else 400
        for a in main:
            w = a["work"]
            if w in ("tcp_bulk", "tcp_D_1", "tcp_U_4", "tcp_D_4"):
                require(a["bytes"] > 0 and a["wall_ms"] > 0, "TCP byte count")
            elif w.startswith("udp_") and w.split("_")[1].isdigit():
                require(0 <= a["valid"] <= a["n"] and a.get("bytes", 0) == a["valid"] * int(w.split("_")[1]), "UDP echo accounting")
            else:
                require(a["n"] == samples and sum(a[k] for k in ("valid", "other_path", "peer_dns", "timeout", "other_error")) == a["n"], "transaction accounting")
        data[LKEY[suite][1]] = main

    data[LKEY[suite][0]] = ph
    data[LKEY[suite][2]] = events

def metric_rows(data):
    values = defaultdict(list)
    def add(s, m, f, t, w, k, unit, how, value, den=1):
        values[(s, m, f, t, w, k, unit, how)].append((value, den))
    for r in data.get("measurements", []):
        g = ("main", r["mode"], r["family"], r["traffic"], r["work"])
        for metric in ("p50_us", "p95_us", "p99_us"):
            if metric in r:
                add(*g, metric, "us", "median", r[metric])
        if r["work"] in ("tcp_bulk", "tcp_D_1", "tcp_U_4", "tcp_D_4"):
            add(*g, "goodput", "Gbit/s", "median", r["bytes"] * 8 / r["wall_ms"] / 1e6)
            add(*g, "core_cpu", "CPU-s/GiB", "median", r["core_ticks"] / data["metadata"]["hz"] / (r["bytes"] / 2**30))
        else:
            add(*g, "not_valid", "%", "pooled", 100 * (r["n"] - r["valid"]), r["n"])
    for p in data.get("main_phases", []):
        if "pss_kib" in p:
            add("main", p["mode"], "all", "process", "ready", "PSS", "MiB", "median", p["pss_kib"] / 1024)
    for r in data.get("directional_udp", []):
        g = ("udp", r["mode"], r["family"], r["direction"], f"{r['Size']}B_{r['Rate']}pps")
        add(*g, "setup_or_control_failure", "runs", "sum", int(bool(r.get("failure"))))
        if r.get("failure") or not r["Sent"]:
            continue
        add(*g, "offered", "Mbit/s", "median", r["Sent"] * r["Size"] * 8 / (1000 * r["sender_ms"]))
        add(*g, "goodput", "Mbit/s", "median", r["received"] * r["Size"] * 8 / (1000 * r["sender_ms"]))
        add(*g, "loss", "%", "pooled", 100 * (r["Sent"] - r["received"]), r["Sent"])
        if "gap_variation_p95_us" in r:
            add(*g, "spacing_variation_p95", "us", "median", r["gap_variation_p95_us"])
        for k in ("reorder", "duplicate", "invalid"):
            add(*g, k, "packets", "sum", r[k])
    for r in data.get("dns_source", []):
        g = ("udp", r["mode"], r["family"], "dns", r["protocol"] + "_" + r["rr"])
        for k in ("core", "peer", "timeout", "other"):
            add(*g, k, "answers", "sum", r[k])
    output = {}
    for key, vs in values.items():
        nums = [v for v, _ in vs]
        agg = key[-1]
        v = statistics.median(nums) if agg == "median" else sum(nums)
        if agg == "pooled":
            v /= sum(n for _, n in vs)
        output[key] = (v, len(vs))
    return output

def write_summary(path):
    path = Path(path)
    rows = metric_rows(read_json(path))
    out = path.parent / "summary.csv"
    with out.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["suite", "mode", "family", "path/direction", "workload", "metric", "unit", "aggregation", "value", "rounds"])
        for k, (v, n) in rows.items():
            w.writerow([*k, round(v, 6), n])
    return out

def compare(path_a, path_b, out_path):
    ra, rb = metric_rows(read_json(path_a)), metric_rows(read_json(path_b))
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["suite", "mode", "family", "path/direction", "workload", "metric", "unit", "aggregation", "A", "B", "B_minus_A", "rounds_A", "rounds_B"])
        for k in sorted(set(ra) | set(rb)):
            va, na = ra.get(k, (None, 0))
            vb, nb = rb.get(k, (None, 0))
            diff = round(vb - va, 6) if va is not None and vb is not None else ""
            w.writerow([*k, round(va, 6) if va is not None else "", round(vb, 6) if vb is not None else "", diff, na, nb])
    return out
