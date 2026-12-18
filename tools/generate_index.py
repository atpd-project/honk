#!/usr/bin/env python3
"""Generate bench index.json, index/<suite>.md, and slim README.md dashboard.

Supports both legacy flat layout (runs/<run-id>/) and structured layout
(runs/<suite>/<YYYY-MM>/<run-id>/). Pure Python standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SUITES = ("stress", "server", "windows", "android", "nfqueue")
SUITE_LABELS = {
    "stress": "Linux 20G Stress Compare (`stress-compare.yml`)",
    "server": "Linux Server Protocol Bench (`bench-server.yml`)",
    "windows": "Windows TUN / Server Bench (`bench-server.yml`)",
    "android": "Android Device Bench",
    "nfqueue": "NFQUEUE Overhead Bench",
}
REPORT_FILES = {
    "stress": "stress-report.json",
    "server": "report.json",
    "windows": "report.json",
    "android": "measurements.json",
    "nfqueue": "nfqueue-report.json",
}
SHA_RE = re.compile(r"\(([0-9a-f]{7,40})\)")
DATE_RE = re.compile(r"(20\d{2})(\d{2})(\d{2})")


def git_run_history(repo: Path) -> dict[str, dict[str, str]]:
    """Map run dir relative path (e.g. runs/50318465664) -> archive date/sha/subject."""
    out = subprocess.check_output(
        ["git", "-C", str(repo), "log", "--format=__COMMIT__%H\t%aI\t%s", "--name-only"],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    info: dict[str, dict[str, str]] = {}
    cur_sha = cur_date = cur_subj = ""
    for raw in out.splitlines():
        if raw.startswith("__COMMIT__"):
            parts = raw[len("__COMMIT__") :].split("\t", 2)
            if len(parts) == 3:
                cur_sha, cur_date, cur_subj = parts
            continue
        if not raw.startswith("runs/"):
            continue
        segs = raw.split("/")
        if len(segs) >= 3 and segs[1] in SUITES and re.fullmatch(r"\d{4}-\d{2}", segs[2]):
            if len(segs) < 5:
                continue
            run_key = "/".join(segs[:4])
        else:
            run_key = "/".join(segs[:2])
        # git log walks newest -> oldest; keep the earliest (creation) date and latest subject
        if run_key not in info:
            info[run_key] = {
                "archive_commit": cur_sha[:12],
                "date": cur_date[:10],
                "subject": cur_subj,
            }
        else:
            info[run_key]["date"] = cur_date[:10]
    return info


def discover_runs(runs_dir: Path) -> list[tuple[str, str, Path]]:
    """Return list of (suite, run_id, path)."""
    found: list[tuple[str, str, Path]] = []
    if not runs_dir.is_dir():
        return found
    for entry in sorted(runs_dir.iterdir()):
        if not entry.is_dir():
            continue
        name = entry.name
        if name in SUITES:
            for ym in sorted(entry.iterdir()):
                if not ym.is_dir():
                    continue
                for run_dir in sorted(ym.iterdir()):
                    if run_dir.is_dir():
                        found.append((name, run_dir.name, run_dir))
            continue
        if name.startswith("server-"):
            suite = "server"
        elif name.startswith("windows-"):
            suite = "windows"
        elif name.startswith("nfqueue-"):
            suite = "nfqueue"
        elif name.isdigit():
            suite = "stress"
        else:
            suite = "android"
        found.append((suite, name, entry))
    return found


def extract_commit(subject: str, meta_honk: str | None) -> str:
    m = SHA_RE.search(subject)
    if m:
        return m.group(1)[:12]
    if meta_honk:
        hm = re.search(r"-([0-9a-f]{7,12})$", meta_honk.strip())
        if hm:
            return hm.group(1)
    return ""


def parse_entry(repo: Path, suite: str, run_id: str, path: Path, hist: dict[str, dict[str, str]]) -> dict[str, Any]:
    rel = path.relative_to(repo).as_posix()
    h = hist.get(rel, {})
    date = h.get("date", "")
    if not date:
        dm = DATE_RE.search(run_id)
        if dm:
            date = f"{dm.group(1)}-{dm.group(2)}-{dm.group(3)}"
    subject = h.get("subject", "")
    report_name = REPORT_FILES[suite]
    report_path = path / report_name
    summary_path = path / "summary.md"

    honk_ver = ""
    competitors: dict[str, str] = {}
    kernel = ""
    runner = ""
    valid = False
    note = ""

    if report_path.is_file():
        try:
            data = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            note = f"invalid json: {exc.__class__.__name__}"
            data = None
        if isinstance(data, dict):
            if suite == "stress":
                meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
                scenarios = data.get("scenarios")
                valid = bool(scenarios)
                kernel = str(meta.get("uname", ""))
                if "azure" in kernel:
                    runner = "azure"
                elif "aws" in kernel:
                    runner = "aws"
                if meta.get("singbox_version"):
                    competitors["sing-box"] = str(meta["singbox_version"])
                if meta.get("concord_rev"):
                    competitors["concord"] = str(meta["concord_rev"])
                if meta.get("honk_size_mib"):
                    honk_ver = f"{meta['honk_size_mib']} MiB"
                if not valid:
                    note = "empty scenarios"
            elif suite == "windows":
                valid = bool(data.get("honk") or data.get("functional"))
                runner = "windows"
                if data.get("singbox_version"):
                    competitors["sing-box"] = str(data["singbox_version"])
                if data.get("honk_size_mib"):
                    honk_ver = f"{data['honk_size_mib']} MiB"
                if not valid:
                    note = "empty results"
            elif suite == "server":
                valid = bool(data.get("honk_server") or data.get("functional"))
                runner = "linux"
                if data.get("singbox_version"):
                    competitors["sing-box"] = str(data["singbox_version"])
                if data.get("shoes_version"):
                    competitors["shoes"] = str(data["shoes_version"])
                if not valid:
                    note = "empty results"
            elif suite == "android":
                meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
                valid = bool(data.get("measurements"))
                kernel = str(meta.get("kernel", ""))
                runner = str(meta.get("model", "android"))
                honk_ver = str(meta.get("honk_version", ""))
                for key, label in (("singbox_version", "sing-box"), ("shoes_version", "shoes")):
                    if meta.get(key):
                        competitors[label] = str(meta[key])
                if not valid:
                    note = "empty measurements"
            elif suite == "nfqueue":
                valid = bool(data.get("results"))
                kernel = str(data.get("kernel", ""))
                runner = "azure" if "azure" in kernel else ("aws" if "aws" in kernel else "linux")
                if not valid:
                    note = "empty results"
    else:
        note = f"missing {report_name}"

    commit = extract_commit(subject, honk_ver)
    return {
        "suite": suite,
        "run_id": run_id,
        "path": rel,
        "date": date,
        "commit": commit,
        "honk_version": honk_ver,
        "competitors": competitors,
        "runner": runner,
        "kernel": kernel,
        "valid": valid,
        "note": note,
        "summary_path": (summary_path.relative_to(repo).as_posix() if summary_path.is_file() else ""),
        "report_path": (report_path.relative_to(repo).as_posix() if report_path.is_file() else ""),
    }


def fmt_competitors(comp: dict[str, str]) -> str:
    if not comp:
        return "-"
    return "; ".join(f"{k}: `{v}`" for k, v in comp.items())


def render_suite_table(entries: list[dict[str, Any]], limit: int | None = None) -> str:
    rows = entries[:limit] if limit is not None else entries
    lines = [
        "| Date | Run | Commit | Honk | Competitors | Runner / Kernel | Valid |",
        "|---|---|---|---|---|---|---|",
    ]
    for e in rows:
        link = f"[`{e['run_id']}`](../{e['summary_path']})" if e["summary_path"] else f"`{e['run_id']}`"
        rk = " / ".join(x for x in (e["runner"], e["kernel"]) if x) or "-"
        status = "yes" if e["valid"] else f"no ({e['note']})"
        lines.append(
            f"| {e['date'] or '-'} | {link} | `{e['commit'] or '-'}` | "
            f"{e['honk_version'] or '-'} | {fmt_competitors(e['competitors'])} | {rk} | {status} |"
        )
    return "\n".join(lines) + "\n"


def render_readme(by_suite: dict[str, list[dict[str, Any]]], total: int, reviews: list[str]) -> str:
    lines = [
        "# honk-box Benchmark Archive (`bench`)",
        "",
        "Dashboard generated by [`tools/generate_index.py`](tools/generate_index.py) from [`index.json`](index.json).",
        "",
        f"- **Total archived runs**: `{total}`",
        "- **Machine-readable index**: [`index.json`](index.json)",
        "- **Reviews archive**: [`reviews/README.md`](reviews/README.md)",
        "- **Layout for new runs**: `runs/<suite>/<YYYY-MM>/<run-id>/` (legacy flat `runs/<run-id>/` stays in place and is indexed automatically).",
        "",
        "## Latest Run per Suite",
        "",
        "| Suite | Total | Latest Date | Latest Run | Commit | Competitors | Valid | Full Index |",
        "|---|---:|---|---|---|---|---|---|",
    ]
    for suite in SUITES:
        entries = by_suite.get(suite, [])
        if not entries:
            continue
        latest = entries[0]
        run_link = f"[`{latest['run_id']}`]({latest['summary_path']})" if latest["summary_path"] else f"`{latest['run_id']}`"
        status = "yes" if latest["valid"] else f"no ({latest['note']})"
        lines.append(
            f"| {suite} | {len(entries)} | {latest['date'] or '-'} | {run_link} | "
            f"`{latest['commit'] or '-'}` | {fmt_competitors(latest['competitors'])} | "
            f"{status} | [`index/{suite}.md`](index/{suite}.md) |"
        )
    lines.extend(["", "## Suite Indexes", ""])
    for suite in SUITES:
        if by_suite.get(suite):
            lines.append(f"- [{SUITE_LABELS[suite]}](index/{suite}.md) ({len(by_suite[suite])} runs)")
    if reviews:
        lines.extend(["", "## Reviews", ""])
        for name in reviews:
            lines.append(f"- [`reviews/{name}`](reviews/{name})")
    lines.extend(
        [
            "",
            "## Maintenance",
            "",
            "```bash",
            "python3 tools/generate_index.py          # regenerate index.json, index/*.md, README.md",
            "python3 tools/generate_index.py --check  # CI gate: fail if index.json is stale",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def build_index(repo: Path) -> dict[str, Any]:
    hist = git_run_history(repo)
    discovered = discover_runs(repo / "runs")
    entries = [parse_entry(repo, s, rid, p, hist) for s, rid, p in discovered]
    # Sort newest first: date desc, numeric run_id desc where applicable, run_id desc
    def sort_key(e: dict[str, Any]) -> tuple[str, int, str]:
        rid = e["run_id"]
        tail = re.search(r"(\d+)$", rid)
        num = int(tail.group(1)) if tail else 0
        return (e["date"], num, rid)

    entries.sort(key=sort_key, reverse=True)
    return {
        "schema_version": 1,
        "total_runs": len(entries),
        "counts_by_suite": {s: sum(1 for e in entries if e["suite"] == s) for s in SUITES},
        "runs": entries,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=".", help="Path to bench branch worktree")
    parser.add_argument("--check", action="store_true", help="Fail if index.json is missing or stale")
    args = parser.parse_args()
    repo = Path(args.repo).resolve()

    index_data = build_index(repo)
    index_json = json.dumps(index_data, indent=2, ensure_ascii=False) + "\n"
    index_file = repo / "index.json"

    if args.check:
        if not index_file.is_file():
            print("ERROR: index.json is missing", file=sys.stderr)
            return 1
        current = index_file.read_text(encoding="utf-8")
        if current != index_json:
            print("ERROR: index.json is stale; run python3 tools/generate_index.py", file=sys.stderr)
            return 1
        print(f"OK: index.json up to date ({index_data['total_runs']} runs)")
        return 0

    index_file.write_text(index_json, encoding="utf-8")
    index_dir = repo / "index"
    index_dir.mkdir(exist_ok=True)
    by_suite: dict[str, list[dict[str, Any]]] = {s: [] for s in SUITES}
    for e in index_data["runs"]:
        by_suite[e["suite"]].append(e)

    for suite in SUITES:
        entries = by_suite[suite]
        if not entries:
            continue
        md = (
            f"# {SUITE_LABELS[suite]}\n\n"
            f"- **Runs**: `{len(entries)}` (valid: `{sum(1 for e in entries if e['valid'])}`)\n"
            f"- Back to [README.md](../README.md) | [`index.json`](../index.json)\n\n"
            + render_suite_table(entries)
        )
        (index_dir / f"{suite}.md").write_text(md, encoding="utf-8")

    reviews_dir = repo / "reviews"
    reviews = sorted(
        p.name for p in reviews_dir.iterdir() if p.is_file() and p.suffix == ".md" and p.name != "README.md"
    ) if reviews_dir.is_dir() else []
    (repo / "README.md").write_text(
        render_readme(by_suite, index_data["total_runs"], reviews),
        encoding="utf-8",
    )
    print(f"Generated index.json ({index_data['total_runs']} runs), index/*.md, README.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
