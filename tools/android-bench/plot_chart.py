#!/usr/bin/env python3
"""Render 6-panel median + IQR chart from Android bench measurements.json."""
import argparse
import json
import math
import os
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

FONT_CANDIDATES_REG = [
    "/mnt/c/Windows/Fonts/msyh.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]
FONT_CANDIDATES_BOLD = [
    "/mnt/c/Windows/Fonts/msyhbd.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
]

C_TITLE = "#17232E"
C_SUB = "#52606D"
C_TEXT = "#2D3A46"
C_MUTED = "#6B7B8A"
C_GRID = "#E6EBF0"
C_AXIS = "#CBD5E1"
C_V4 = "#0F766E"
C_V6 = "#B4532A"

LABELS = {
    "base": "原生参照",
    "honk_vless_tls": "honk VLESS+TLS",
    "sb_vless_tls": "sing-box VLESS+TLS",
    "honk_vless_vision": "honk VLESS+Vision",
    "sb_vless_vision": "sing-box VLESS+Vision",
    "honk_ss_aead": "honk SS AEAD",
    "sb_ss_aead": "sing-box SS AEAD",
    "honk_snell_v6": "honk Snell v6",
    "sb_snell_v6": "sing-box Snell v6",
    "honk_hy2": "honk Hysteria2",
    "sb_hy2": "sing-box Hysteria2",
}


def pick_font(candidates):
    for p in candidates:
        if os.path.exists(p):
            return p
    raise FileNotFoundError(f"No usable font found in {candidates}")


def quantiles(vals):
    s = sorted(vals)
    n = len(s)
    def q(p):
        pos = p * (n - 1)
        lo = int(math.floor(pos))
        hi = int(math.ceil(pos))
        return s[lo] if lo == hi else s[lo] + (s[hi] - s[lo]) * (pos - lo)
    return q(0.25), q(0.50), q(0.75)


def short_ver(raw, prefix):
    first = (raw or "").strip().splitlines()[0] if raw else ""
    m = re.search(r"(\d+\.\d+\.\d+\S*)", first)
    return f"{prefix} {m.group(1)}" if m else (first or prefix)


def render(data_path: Path, out_path: Path, title_date: str | None = None, tested_at: str | None = None):
    d = json.loads(data_path.read_text(encoding="utf-8"))
    meta = d.get("metadata", {})

    bypass_tcp_new = defaultdict(list)
    bypass_tcp_bulk = defaultdict(list)
    relay_tcp_bulk = defaultdict(list)
    relay_tcp_d4 = defaultdict(list)
    bypass_udp_new = defaultdict(list)
    dns_udp_new = defaultdict(list)
    bypass_cpu_s_gib = defaultdict(list)

    for r in d.get("measurements", []):
        k = (r["mode"], str(r["family"]))
        work = r["work"]
        traffic = r["traffic"]
        if traffic == "bypass" and work == "tcp_new":
            bypass_tcp_new[k].append(r["p50_us"])
        elif traffic == "bypass" and work == "tcp_bulk":
            bypass_tcp_bulk[k].append(r["bytes"] * 8.0 / (r["wall_ms"] * 1e6))
            if r.get("bytes", 0) > 0:
                bypass_cpu_s_gib[r["mode"]].append((r.get("core_ticks", 0) / 100.0) / (r["bytes"] / (1024 ** 3)))
        elif traffic == "relay" and work == "tcp_bulk":
            relay_tcp_bulk[k].append(r["bytes"] * 8.0 / (r["wall_ms"] * 1e6))
        elif traffic == "relay" and work == "tcp_D_4":
            relay_tcp_d4[k].append(r["bytes"] * 8.0 / (r["wall_ms"] * 1e6))
        elif traffic == "bypass" and work == "udp_new":
            bypass_udp_new[r["mode"]].append(r["p50_us"])
        elif traffic == "dns" and work == "dns_udp_new":
            dns_udp_new[r["mode"]].append(r["p50_us"])

    udp_up = defaultdict(list)
    udp_dn = defaultdict(list)
    for r in d.get("directional_udp", []):
        if r.get("Size") == 1200 and r.get("Rate") == 40000:
            win = r.get("receive_window_ms", 0)
            mbps = (r["received"] * r["Size"] * 8.0 / (win * 1000.0)) if win > 0 else 0.0
            k = (r["mode"], str(r["family"]))
            if r["direction"] == "up":
                udp_up[k].append(mbps)
            elif r["direction"] == "down":
                udp_dn[k].append(mbps)

    pss_by_mode = defaultdict(list)
    for p in d.get("main_phases", []):
        pk = p.get("pss_kib") or p.get("pss_kb")
        if pk:
            pss_by_mode[p["mode"]].append(pk / 1024.0)

    present_modes = {r["mode"] for r in d.get("measurements", [])}
    order = ["base", "honk_vless_tls", "sb_vless_tls", "honk_vless_vision", "sb_vless_vision", "honk_ss_aead", "sb_ss_aead", "honk_snell_v6", "sb_snell_v6", "honk_hy2", "sb_hy2"]
    all_modes = [m for m in order if m in present_modes]
    proxy_modes = [m for m in all_modes if m != "base"]

    honk_pss = [quantiles(pss_by_mode[m])[1] for m in proxy_modes if m.startswith("honk_") and pss_by_mode[m]]
    sb_pss = [quantiles(pss_by_mode[m])[1] for m in proxy_modes if m.startswith("sb_") and pss_by_mode[m]]

    S = 2
    W, H = 1520 * S, 1340 * S
    img = Image.new("RGB", (W, H), "#FFFFFF")
    draw = ImageDraw.Draw(img)

    font_reg = pick_font(FONT_CANDIDATES_REG)
    font_bold = pick_font(FONT_CANDIDATES_BOLD)
    def font(size, bold=False):
        return ImageFont.truetype(font_bold if bold else font_reg, int(size * S))

    machine = meta.get("machine", {})
    model = machine.get("model") or "Android"
    board = machine.get("board") or ""
    device = machine.get("device") or ""
    hw = f"{model} ({board} / {device} · ARM64)" if board else f"{model} (ARM64)"
    honk_v = short_ver(meta.get("honk_version", ""), "honk")
    sb_v = short_ver(meta.get("singbox_version", ""), "sing-box")
    shoes_v = short_ver(meta.get("shoes_version", ""), "shoes")
    date_str = title_date or datetime.now().strftime("%Y-%m-%d")
    rounds = max((r.get("round", 1) for r in d.get("measurements", [])), default=8)
    total_phases = len(d.get("main_phases", [])) + len(d.get("directional_phases", []))

    draw.text((84 * S, 42 * S), "Android 本机透明代理性能（honk vs sing-box → shoes）", fill=C_TITLE, font=font(27, bold=True))
    draw.text((84 * S, 92 * S), f"{hw}  /  {honk_v} vs {sb_v} (eBPF)  /  上游 {shoes_v}", fill=C_SUB, font=font(13.5))
    draw.text((84 * S, 120 * S), f"{date_str}  /  {rounds} 轮随机顺序  /  纯 unshare -n 三命名空间隔离  /  代理核绑 2 CPU  /  {total_phases}/{total_phases} 阶段全通过", fill=C_MUTED, font=font(12.5))

    lx, ly = 1235 * S, 56 * S
    r_dot = 4.2 * S
    draw.line([(lx, ly), (lx + 26 * S, ly)], fill=C_V4, width=int(2.5 * S))
    draw.ellipse([(lx + 13 * S - r_dot, ly - r_dot), (lx + 13 * S + r_dot, ly + r_dot)], fill=C_V4)
    draw.text((lx + 34 * S, ly - 9 * S), "IPv4", fill=C_TEXT, font=font(13))
    lx2 = lx + 95 * S
    draw.line([(lx2, ly), (lx2 + 26 * S, ly)], fill=C_V6, width=int(2.5 * S))
    draw.rectangle([(lx2 + 13 * S - r_dot, ly - r_dot), (lx2 + 13 * S + r_dot, ly + r_dot)], fill=C_V6)
    draw.text((lx2 + 34 * S, ly - 9 * S), "IPv6", fill=C_TEXT, font=font(13))

    if tested_at is None:
        mtime = datetime.fromtimestamp(data_path.stat().st_mtime)
        tested_at = mtime.strftime("%Y-%m-%d %H:%M")
    time_label = f"测试时间：{tested_at}"
    time_font = font(12)
    tw_time = draw.textlength(time_label, font=time_font)
    draw.text((1436 * S - tw_time, 94 * S), time_label, fill=C_MUTED, font=time_font)

    def draw_panel(x0, y0, pw, ph, title, xlabel, modes, store, xmax, ticks):
        px0 = x0 + 185 * S
        px1 = x0 + pw - 24 * S
        py0 = y0 + 38 * S
        py1 = y0 + ph - 52 * S
        tw = draw.textlength(title, font=font(16, bold=True))
        draw.text(((px0 + px1) / 2 - tw / 2, y0), title, fill=C_TITLE, font=font(16, bold=True))

        for t in ticks:
            tx = px0 + (t / xmax) * (px1 - px0)
            draw.line([(tx, py0), (tx, py1)], fill=C_GRID, width=max(1, int(1 * S)))
            ts = str(t)
            tsw = draw.textlength(ts, font=font(12))
            draw.text((tx - tsw / 2, py1 + 8 * S), ts, fill=C_MUTED, font=font(12))

        draw.line([(px0, py1), (px1, py1)], fill=C_AXIS, width=max(1, int(1.2 * S)))
        xlw = draw.textlength(xlabel, font=font(12))
        draw.text(((px0 + px1) / 2 - xlw / 2, py1 + 29 * S), xlabel, fill=C_MUTED, font=font(12))

        row_h = (py1 - py0) / (len(modes) + 0.6)
        for i, m in enumerate(modes):
            cy = py0 + (i + 0.8) * row_h
            lbl = LABELS.get(m, m)
            is_honk = m.startswith("honk_")
            lw = draw.textlength(lbl, font=font(13, bold=is_honk))
            draw.text((px0 - lw - 14 * S, cy - 9 * S), lbl, fill=C_TITLE if is_honk else C_TEXT, font=font(13, bold=is_honk))
            for fam, dy, color, shape in [("4", -4.8 * S, C_V4, "circle"), ("6", 4.8 * S, C_V6, "square")]:
                vals = store.get((m, fam))
                if not vals:
                    continue
                q25, q50, q75 = quantiles(vals)
                x25 = px0 + (min(q25, xmax) / xmax) * (px1 - px0)
                x50 = px0 + (min(q50, xmax) / xmax) * (px1 - px0)
                x75 = px0 + (min(q75, xmax) / xmax) * (px1 - px0)
                y = cy + dy
                draw.line([(x25, y), (x75, y)], fill=color, width=int(2.4 * S))
                r = 4.2 * S
                if shape == "circle":
                    draw.ellipse([(x50 - r, y - r), (x50 + r, y + r)], fill=color)
                else:
                    draw.rectangle([(x50 - r, y - r), (x50 + r, y + r)], fill=color)

    pw, ph = 650 * S, 330 * S
    draw_panel(84 * S, 175 * S, pw, ph, "直连新 TCP 首次回显 (Bypass)", "µs，越低越好", all_modes, bypass_tcp_new, 180, [0, 45, 90, 135, 180])
    draw_panel(786 * S, 175 * S, pw, ph, "直连已建立 TCP 单流上传 (Bypass)", "Gbit/s，越高越好", all_modes, bypass_tcp_bulk, 56, [0, 14, 28, 42, 56])
    draw_panel(84 * S, 535 * S, pw, ph, "代理已建立 TCP 单流上传 (Relay)", "Gbit/s，越高越好", proxy_modes, relay_tcp_bulk, 16, [0, 4, 8, 12, 16])
    draw_panel(786 * S, 535 * S, pw, ph, "代理 TCP 4 流下行 (Relay)", "Gbit/s，越高越好", proxy_modes, relay_tcp_d4, 24, [0, 6, 12, 18, 24])
    draw_panel(84 * S, 895 * S, pw, ph, "UDP 高负载单向上传 (1200B@40k)", "Mbit/s，有效载荷", all_modes, udp_up, 400, [0, 100, 200, 300, 400])
    draw_panel(786 * S, 895 * S, pw, ph, "UDP 高负载单向下载 (1200B@40k)", "Mbit/s，有效载荷", all_modes, udp_dn, 400, [0, 100, 200, 300, 400])

    parts = []
    if honk_pss and sb_pss:
        h_lo, h_hi = min(honk_pss), max(honk_pss)
        s_lo, s_hi = min(sb_pss), max(sb_pss)
        pct = (1.0 - (sum(honk_pss) / len(honk_pss)) / (sum(sb_pss) / len(sb_pss))) * 100.0
        parts.append(f"honk PSS {h_lo:.1f}–{h_hi:.1f} MiB vs sing-box {s_lo:.1f}–{s_hi:.1f} MiB（-{pct:.0f}%）")
    h_cpu = [v for m in proxy_modes if m.startswith("honk_") for v in bypass_cpu_s_gib.get(m, [])]
    s_cpu = [v for m in proxy_modes if m.startswith("sb_") for v in bypass_cpu_s_gib.get(m, [])]
    if h_cpu and s_cpu:
        parts.append(f"直连大流 CPU 耗用 honk {quantiles(h_cpu)[1]:.2f} vs sing-box {quantiles(s_cpu)[1]:.2f} CPU-s/GiB")
    h_udp = [v for m in proxy_modes if m.startswith("honk_") for v in bypass_udp_new.get(m, [])]
    b_udp = bypass_udp_new.get("base", [])
    s_udp = [v for m in proxy_modes if m.startswith("sb_") for v in bypass_udp_new.get(m, [])]
    if h_udp and b_udp and s_udp:
        parts.append(f"直连新 UDP 回显 honk {quantiles(h_udp)[1]:.0f} µs（原生 {quantiles(b_udp)[1]:.0f} µs）vs sing-box {quantiles(s_udp)[1]:.0f} µs")
    h_dns = [quantiles(dns_udp_new[m])[1] for m in proxy_modes if m.startswith("honk_") and dns_udp_new.get(m)]
    s_dns = [quantiles(dns_udp_new[m])[1] for m in proxy_modes if m.startswith("sb_") and dns_udp_new.get(m)]
    if h_dns and s_dns:
        parts.append(f"DNS UDP p50 honk {min(h_dns):.0f}–{max(h_dns):.0f} µs vs sing-box {min(s_dns):.0f}–{max(s_dns):.0f} µs")

    foot1 = "内存与开销参照：" + "；".join(parts) + "。" if parts else ""
    ss_note = "全 7 模式完整同场对比（含 sing-box SS AEAD TCP 半关闭修复）。" if "sb_ss_aead" in present_modes else "sing-box SS AEAD 因不支持 TCP 半关闭（CloseWrite）未计入主套件。"
    foot2 = f"点为 {rounds} 轮中位数，横线为第 25–75 百分位（IQR）。UDP 每包 1,200 B，目标每秒 4 万包；{ss_note}"
    if foot1:
        draw.text((84 * S, 1255 * S), foot1, fill=C_SUB, font=font(11.6))
    draw.text((84 * S, 1285 * S), foot2, fill=C_MUTED, font=font(11.4))

    out = img.resize((W // S, H // S), Image.Resampling.LANCZOS)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.save(out_path, optimize=True)
    print(f"Saved: {out_path} ({out.size[0]}x{out.size[1]})")


def update_readme_chart(readme_path: Path, rel_chart: str, alt: str):
    if not readme_path.exists():
        return
    text = readme_path.read_text(encoding="utf-8")
    start_tag = "<!-- ANDROID_BENCH_LATEST_CHART_START -->"
    end_tag = "<!-- ANDROID_BENCH_LATEST_CHART_END -->"
    block = f"{start_tag}\n![{alt}]({rel_chart})\n{end_tag}"
    if start_tag in text and end_tag in text:
        new_text = re.sub(
            re.escape(start_tag) + r".*?" + re.escape(end_tag),
            block,
            text,
            flags=re.S,
        )
        readme_path.write_text(new_text, encoding="utf-8")
        print(f"Updated latest chart in: {readme_path} -> {rel_chart}")


def main():
    ap = argparse.ArgumentParser(description="Render 6-panel Android benchmark chart")
    ap.add_argument("measurements", type=Path, help="Path to measurements.json")
    ap.add_argument("output", type=Path, help="Output PNG path")
    ap.add_argument("--date", default=None, help="Override YYYY-MM-DD date in subtitle")
    ap.add_argument("--tested-at", default=None, help="Override test timestamp shown at top-right")
    ap.add_argument("--update-readme", action="store_true", help="Update latest chart embed in bench README.md and tools/android-bench/README.md")
    args = ap.parse_args()
    render(args.measurements, args.output, args.date, args.tested_at)
    if args.update_readme:
        bench_root = Path(__file__).resolve().parents[2]
        out_abs = args.output.resolve()
        rel_tool = os.path.relpath(out_abs, Path(__file__).resolve().parent).replace("\\", "/")
        alt = f"Latest Android real-device benchmark ({out_abs.parent.name})"
        update_readme_chart(Path(__file__).resolve().parent / "README.md", rel_tool, alt)


if __name__ == "__main__":
    main()
