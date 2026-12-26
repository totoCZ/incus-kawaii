#!/usr/bin/env python3
"""incus-mem.py - Inspect real memory usage of running Incus containers.

Reads cgroup v2 memory accounting (/sys/fs/cgroup/lxc.payload.*) combined with
per-process /proc/<pid>/{status,smaps_rollup,cmdline,exe} so page cache, tmpfs
shmem, shared libraries, and host-charged incusd init helpers are cleanly
separated from real anonymous memory.
"""

import argparse
import json
import os
import shutil
import sys
from collections import defaultdict
from pathlib import Path

CGROUP_ROOT = Path("/sys/fs/cgroup")

RUNTIME_ORDER = [
    "Compiled/Native",
    "Python",
    "JVM/Java",
    "JS/Node",
    "JS/Bun",
    "JS/Deno",
    "Browser",
    ".NET/CLR",
    "Other-Dyn",
    "Wrapper",
    "Shell/Init",
    "Incusd-Init",
]

DYNAMIC_RUNTIMES = {
    "Python",
    "JVM/Java",
    "JS/Node",
    "JS/Bun",
    "JS/Deno",
    "Browser",
    ".NET/CLR",
    "Other-Dyn",
}


def read_int(path: Path) -> int:
    try:
        return int(path.read_text().strip())
    except Exception:
        return 0


def read_kv(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    out[parts[0]] = int(parts[1])
                except ValueError:
                    pass
    except Exception:
        pass
    return out


def read_meminfo() -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                out[parts[0].rstrip(":")] = int(parts[1]) * 1024
    except Exception:
        pass
    return out


def get_all_pids(cg_dir: Path) -> list[int]:
    pids: set[int] = set()
    for root, _dirs, _files in os.walk(cg_dir):
        procs_file = Path(root) / "cgroup.procs"
        try:
            for line in procs_file.read_text().splitlines():
                line = line.strip()
                if line.isdigit():
                    pids.add(int(line))
        except Exception:
            pass
    return sorted(pids)


def parse_status(pid: int) -> dict | None:
    info: dict = {}
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            k = k.strip()
            v = v.strip()
            if k in ("Name", "PPid", "Threads"):
                info[k] = v
            elif k in ("VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSwap"):
                parts = v.split()
                if parts and parts[0].isdigit():
                    info[k] = int(parts[0]) * 1024
    except Exception:
        return None
    return info


def parse_smaps_rollup(pid: int) -> dict[str, int]:
    out: dict[str, int] = {}
    try:
        for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            parts = v.strip().split()
            if parts and parts[0].isdigit():
                out[k.strip()] = int(parts[0]) * 1024
    except Exception:
        pass
    return out


def parse_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        if not raw:
            return ""
        return " ".join(p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p)
    except Exception:
        return ""


def parse_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except Exception:
        return ""


def classify_runtime(proc: dict) -> str:
    exe_full = (proc.get("exe") or "").lower()
    exe = exe_full.split("/")[-1]
    name = (proc.get("name") or "").lower()

    if "incusd" in exe:
        return "Incusd-Init"
    if any(b in exe for b in ("chrome", "chromium", "headless_shell", "firefox")):
        return "Browser"
    if exe in ("node", "nodejs") or exe.startswith("node-") or name in ("node", "nodejs") or name.startswith("next-server"):
        return "JS/Node"
    if exe == "bun" or name == "bun":
        return "JS/Bun"
    if exe == "deno" or name == "deno":
        return "JS/Deno"
    if exe.startswith("python") or "pypy" in exe or name.startswith("python"):
        return "Python"
    if exe == "java" or name == "java":
        return "JVM/Java"
    if exe == "dotnet" or name == "dotnet":
        return ".NET/CLR"
    if exe in ("ruby", "perl", "php", "lua", "erl", "beam.smp"):
        return "Other-Dyn"
    if exe in ("uv", "npx", "pnpm"):
        return "Wrapper"
    if exe in ("bash", "sh", "dash", "ash", "tini", "dumb-init", "catatonit", "pause") or exe.startswith("s6-"):
        return "Shell/Init"
    return "Compiled/Native"


def fmt_bytes(b: int) -> str:
    if b >= 1024**3:
        return f"{b / 1024**3:.2f}G"
    if b >= 1024**2:
        return f"{b / 1024**2:.1f}M"
    if b >= 1024:
        return f"{b / 1024:.0f}K"
    return f"{b}B"


def collect(include_incusd: bool = False) -> tuple[list[dict], int, int]:
    containers: list[dict] = []
    excluded_incusd = 0
    unreadable_pids = 0

    if not CGROUP_ROOT.is_dir():
        return containers, excluded_incusd, unreadable_pids

    for entry in sorted(CGROUP_ROOT.iterdir()):
        if not entry.is_dir() or not entry.name.startswith("lxc.payload."):
            continue
        name = entry.name[len("lxc.payload."):]
        mem_cur = read_int(entry / "memory.current")
        mem_swap = read_int(entry / "memory.swap.current")
        mstat = read_kv(entry / "memory.stat")
        pids = get_all_pids(entry)

        procs: list[dict] = []
        for pid in pids:
            st = parse_status(pid)
            if st is None:
                unreadable_pids += 1
                continue
            smaps = parse_smaps_rollup(pid)
            exe = parse_exe(pid)
            cmd = parse_cmdline(pid)
            proc = {
                "pid": pid,
                "name": st.get("Name", ""),
                "threads": int(st["Threads"]) if str(st.get("Threads", "")).isdigit() else 1,
                "exe": exe,
                "cmd": cmd,
                "rss": st.get("VmRSS", 0),
                "rss_anon": st.get("RssAnon", 0),
                "rss_file": st.get("RssFile", 0),
                "rss_shmem": st.get("RssShmem", 0),
                "swap": st.get("VmSwap", 0),
                "pss": smaps.get("Pss", 0),
                "pss_anon": smaps.get("Pss_Anon", 0),
            }
            proc["runtime"] = classify_runtime(proc)
            if proc["runtime"] == "Incusd-Init" and not include_incusd:
                excluded_incusd += 1
                continue
            procs.append(proc)

        procs.sort(key=lambda p: (p["pss_anon"] or p["rss_anon"], p["pss"]), reverse=True)

        # Compute dominant runtime (by Pss_Anon, fallback RssAnon)
        rt_mem: dict[str, int] = defaultdict(int)
        for p in procs:
            rt_mem[p["runtime"]] += p["pss_anon"] or p["rss_anon"]
        dominant_rt = max(rt_mem, key=rt_mem.get) if rt_mem else "-"
        top_proc = ""
        if procs:
            tp = procs[0]
            exe_base = tp["exe"].split("/")[-1] if tp["exe"] else tp["name"]
            if exe_base == "node" and tp["cmd"]:
                parts = tp["cmd"].split()
                script = next((x for x in parts[1:] if not x.startswith("-")), "")
                top_proc = f"node:{Path(script).name}" if script else "node"
            elif exe_base.startswith("python") and tp["cmd"]:
                parts = tp["cmd"].split()
                if "-m" in parts:
                    idx = parts.index("-m")
                    top_proc = f"py:{parts[idx + 1]}" if idx + 1 < len(parts) else exe_base
                else:
                    script = next((x for x in parts[1:] if not x.startswith("-") and x.endswith(".py")), "")
                    top_proc = f"py:{Path(script).name}" if script else exe_base
            else:
                top_proc = exe_base

        # Sum process metrics (excluding incusd-init unless requested)
        cg_anon = mstat.get("anon", 0)
        cg_shmem = mstat.get("shmem", 0)
        cg_file = mstat.get("file", 0)
        cg_kern = mstat.get("kernel", 0)
        sum_pss = sum(p["pss"] for p in procs)
        sum_pss_anon = sum(p["pss_anon"] for p in procs)
        sum_rss = sum(p["rss"] for p in procs)
        has_dynamic = any(p["runtime"] in DYNAMIC_RUNTIMES for p in procs)

        containers.append({
            "container": name,
            "current": mem_cur,
            "anon": cg_anon,
            "real": cg_anon + cg_shmem,
            "shmem": cg_shmem,
            "file": cg_file,
            "kern": cg_kern,
            "swap": mem_swap,
            "pss": sum_pss,
            "pss_anon": sum_pss_anon,
            "rss": sum_rss,
            "proc_count": len(procs),
            "dominant_runtime": dominant_rt,
            "has_dynamic": has_dynamic,
            "top_proc": top_proc,
            "procs": procs,
        })

    return containers, excluded_incusd, unreadable_pids


def trunc(s: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    if width <= 3:
        return s[:width]
    return s[: width - 3] + "..."


def colorize(text: str, code: str, use_color: bool) -> str:
    if not use_color or not code:
        return text
    return f"\033[{code}m{text}\033[0m"


def runtime_color(rt: str) -> str:
    return {
        "Python": "33",      # yellow
        "JVM/Java": "35",    # magenta
        "JS/Node": "32",     # green
        "JS/Bun": "36",      # cyan
        "JS/Deno": "36",
        "Browser": "31",     # red
        ".NET/CLR": "34",    # blue
        "Wrapper": "33",
    }.get(rt, "")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Show real memory usage (anon/shmem/file/PSS/RSS) for running Incus containers."
    )
    parser.add_argument(
        "filters",
        nargs="*",
        help="Optional container name substring filters.",
    )
    parser.add_argument(
        "-s", "--sort",
        default="anon",
        choices=["anon", "real", "pss", "rss", "current", "file", "shmem", "kern", "swap", "name"],
        help="Sort key (default: anon; 'real' = anon + shmem).",
    )
    parser.add_argument(
        "-p", "--procs",
        action="store_true",
        help="Expand per-process breakdown under each container.",
    )
    parser.add_argument(
        "-r", "--runtime",
        action="store_true",
        help="Show summary table grouped by runtime class.",
    )
    parser.add_argument(
        "-d", "--dynamic-only",
        action="store_true",
        help="Show only containers with Python/JVM/JS/Browser/.NET processes.",
    )
    parser.add_argument(
        "-n", "--top",
        type=int,
        default=0,
        help="Show only the top N containers.",
    )
    parser.add_argument(
        "--min-mb",
        type=float,
        default=0.0,
        help="Hide containers below this many MiB on the sort metric.",
    )
    parser.add_argument(
        "--exclude",
        default="",
        help="Comma-separated container names to exclude (e.g. geth,grandine,clickhouse).",
    )
    parser.add_argument(
        "--include-incusd",
        action="store_true",
        help="Include host-charged incusd init helper processes in process sums.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON instead of tables.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors.",
    )
    args = parser.parse_args()

    containers, excluded_incusd, unreadable_pids = collect(include_incusd=args.include_incusd)
    if not containers:
        print("No running Incus containers found under /sys/fs/cgroup/lxc.payload.*", file=sys.stderr)
        return 1

    # Filtering
    excludes = {x.strip() for x in args.exclude.split(",") if x.strip()}
    filters = [f.lower() for f in args.filters]

    shown = []
    for c in containers:
        if c["container"] in excludes:
            continue
        if filters and not any(f in c["container"].lower() for f in filters):
            continue
        if args.dynamic_only and not c["has_dynamic"]:
            continue
        if args.min_mb > 0 and args.sort != "name":
            if c[args.sort] < args.min_mb * 1024**2:
                continue
        shown.append(c)

    if args.sort == "name":
        shown.sort(key=lambda c: c["container"])
    else:
        shown.sort(key=lambda c: c[args.sort], reverse=True)

    if args.top > 0:
        shown = shown[: args.top]

    if args.json:
        out = {
            "host": read_meminfo(),
            "excluded_incusd_pids": excluded_incusd,
            "unreadable_pids": unreadable_pids,
            "containers": shown,
        }
        print(json.dumps(out, indent=2))
        return 0

    use_color = sys.stdout.isatty() and not args.no_color
    term_w = shutil.get_terminal_size((120, 40)).columns
    meminfo = read_meminfo()
    if meminfo:
        mt = fmt_bytes(meminfo.get("MemTotal", 0))
        ma = fmt_bytes(meminfo.get("MemAvailable", 0))
        st = meminfo.get("SwapTotal", 0)
        sf = meminfo.get("SwapFree", 0)
        swap_str = f"swap {fmt_bytes(st - sf)}/{fmt_bytes(st)}" if st else "swap off"
        hdr = f"Host: {mt} total, {ma} avail, {swap_str} | {len(shown)}/{len(containers)} containers | sort={args.sort}"
        print(colorize(hdr, "1", use_color))

    name_w = max([len("CONTAINER")] + [len(c["container"]) for c in shown])
    name_w = min(max(name_w, 12), 28)

    header = (
        f"{'CONTAINER':<{name_w}} {'ANON':>7} {'SHMEM':>7} {'FILE':>7} {'KERN':>6} "
        f"{'PSS':>7} {'RSS':>7} {'SWAP':>6} {'CURRENT':>7} {'N':>3}  {'RUNTIME':<15} TOP PROC"
    )
    prefix_w = name_w + 78  # exact width through RUNTIME + trailing space
    proc_space = max(12, term_w - prefix_w)
    tbl_w = min(max(prefix_w + proc_space, 100), max(term_w, 100))
    print(colorize(header, "1", use_color))
    print("-" * tbl_w)

    for c in shown:
        rt_raw = f"{c['dominant_runtime']:<15}"
        rt_col = colorize(rt_raw, runtime_color(c["dominant_runtime"]), use_color)
        top_proc = trunc(c["top_proc"], proc_space)
        line = (
            f"{trunc(c['container'], name_w):<{name_w}} "
            f"{fmt_bytes(c['anon']):>7} "
            f"{fmt_bytes(c['shmem']):>7} "
            f"{fmt_bytes(c['file']):>7} "
            f"{fmt_bytes(c['kern']):>6} "
            f"{fmt_bytes(c['pss']):>7} "
            f"{fmt_bytes(c['rss']):>7} "
            f"{fmt_bytes(c['swap']):>6} "
            f"{fmt_bytes(c['current']):>7} "
            f"{c['proc_count']:>3}  "
            f"{rt_col} "
            f"{top_proc}"
        )
        print(line)

        if args.procs:
            for p in c["procs"]:
                if args.dynamic_only and p["runtime"] not in DYNAMIC_RUNTIMES:
                    continue
                if p["rss"] < 1024**2 and p["runtime"] in ("Shell/Init", "Compiled/Native"):
                    continue
                p_rt = colorize(f"{p['runtime']:<15}", runtime_color(p["runtime"]), use_color)
                cmd_space = max(20, term_w - 78)
                cmd = trunc(p["cmd"] or p["name"], cmd_space)
                print(
                    f"  └ {p['pid']:<7} "
                    f"anon={fmt_bytes(p['pss_anon'] or p['rss_anon']):>6} "
                    f"pss={fmt_bytes(p['pss']):>6} "
                    f"rss={fmt_bytes(p['rss']):>6} "
                    f"thr={p['threads']:>3}  "
                    f"{p_rt} {cmd}"
                )

    print("-" * tbl_w)
    tot_line = (
        f"{'TOTAL':<{name_w}} "
        f"{fmt_bytes(sum(c['anon'] for c in shown)):>7} "
        f"{fmt_bytes(sum(c['shmem'] for c in shown)):>7} "
        f"{fmt_bytes(sum(c['file'] for c in shown)):>7} "
        f"{fmt_bytes(sum(c['kern'] for c in shown)):>6} "
        f"{fmt_bytes(sum(c['pss'] for c in shown)):>7} "
        f"{fmt_bytes(sum(c['rss'] for c in shown)):>7} "
        f"{fmt_bytes(sum(c['swap'] for c in shown)):>6} "
        f"{fmt_bytes(sum(c['current'] for c in shown)):>7} "
        f"{sum(c['proc_count'] for c in shown):>3}"
    )
    print(colorize(tot_line, "1", use_color))

    if args.runtime:
        print()
        rt_agg: dict[str, dict] = defaultdict(lambda: {"n": 0, "pss_anon": 0, "pss": 0, "rss": 0, "containers": set()})
        for c in shown:
            for p in c["procs"]:
                a = rt_agg[p["runtime"]]
                a["n"] += 1
                a["pss_anon"] += p["pss_anon"] or p["rss_anon"]
                a["pss"] += p["pss"]
                a["rss"] += p["rss"]
                a["containers"].add(c["container"])

        r_hdr = f"{'RUNTIME':<17} {'N':>4} {'PSS_ANON':>9} {'PSS':>9} {'RSS':>9}  CONTAINERS"
        print(colorize(r_hdr, "1", use_color))
        print("-" * min(96, term_w))
        for rt, a in sorted(rt_agg.items(), key=lambda x: x[1]["pss_anon"], reverse=True):
            cs = trunc(", ".join(sorted(a["containers"])), max(20, term_w - 54))
            rt_col = colorize(f"{rt:<17}", runtime_color(rt), use_color)
            print(f"{rt_col} {a['n']:>4} {fmt_bytes(a['pss_anon']):>9} {fmt_bytes(a['pss']):>9} {fmt_bytes(a['rss']):>9}  {cs}")

    notes = []
    if excluded_incusd:
        notes.append(f"excluded {excluded_incusd} host-charged incusd init PIDs (pass --include-incusd to show)")
    if unreadable_pids:
        notes.append(f"{unreadable_pids} PIDs unreadable in /proc (run as root for PSS/RSS/runtime)")
    if notes:
        print(colorize("Note: " + "; ".join(notes), "2", use_color))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
