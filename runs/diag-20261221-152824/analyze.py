"""Summarise diag runs: python3 analyze.py <variant dir>... > table.md

Reads every *.jsonl (one tunnel each) and prints markdown tables:
per tunnel, per kind (native/docker), connect-time distribution, and
the per-tick timeline (P = probe ok, H = held ok, F = fresh TLS <= 15 s;
lower case = failed).
"""

import json
import sys
from pathlib import Path


def load(path):
    evs = [json.loads(l) for l in path.read_text().splitlines() if l.startswith("{")]
    return evs


def kind_of(name):
    return name.split("-")[0]


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    i = min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))
    return xs[i]


def held_cell(s, evs):
    """Whether reply messages kept arriving while no IP packet reached the
    stack: the tick it started (ready tunnels), or for a tunnel that never
    went ready, messages/packets counted over 20 s after the failed probe.
    '?' for runs made before the counters existed."""
    if s["outcome"] == "ready":
        if "stalled_from" not in s:
            return "?"
        return str(s["stalled_from"]) if s["stalled_from"] is not None else "-"
    a = next((e for e in evs if e["ev"] == "rx_after_not_ready"), None)
    if not a:
        return "?"
    dm = a["msgs"][1] - a["msgs"][0]
    di = a["ip"][1] - a["ip"][0]
    return f"held ({dm} msgs, {di} pkts in 20 s)" if dm > 2 and di == 0 else f"{dm} msgs, {di} pkts in 20 s"


def main(dirs):
    runs = []
    for d in dirs:
        for f in sorted(Path(d).glob("*.jsonl")):
            evs = load(f)
            if not any(e["ev"] == "summary" for e in evs):
                continue
            runs.append((Path(d).name, f.stem, evs))

    print("| variant | run | entry gateway | exit gateway | outcome | build s | probes ok | held ok | fresh TLS <=15 s | fresh TLS <=60 s | first probe fail s | held reply msgs from s | timeline |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    agg = {}
    connects = {}
    tlss = {}
    for variant, name, evs in runs:
        s = [e for e in evs if e["ev"] == "summary"][0]
        b = [e for e in evs if e["ev"] == "build"]
        gw = (s.get("gateway") or "?")[:8]
        ipr = s.get("ipr") or ""
        exit_gw = ipr.rsplit("@", 1)[-1][:8] if ipr else "-"
        build_s = round(b[0]["ms"] / 1000, 1) if b else "-"
        key = (variant, kind_of(name))
        a = agg.setdefault(key, dict(n=0, ready=0, alive=0, probes=0, probes_ok=0, held=0, held_ok=0, fresh=0, f15=0, f60=0))
        a["n"] += 1
        timeline = ""
        if s["outcome"] == "ready":
            a["ready"] += 1
            ticks = s["ticks"]
            a["probes"] += ticks
            a["probes_ok"] += s["probes_ok"]
            a["held"] += ticks
            a["held_ok"] += s["held_ok"]
            a["fresh"] += ticks
            a["f15"] += s["fresh_tls_15s"]
            a["f60"] += s["fresh_tls_any"]
            if s["first_probe_fail"] is None:
                a["alive"] += 1
            for e in evs:
                if e["ev"] == "fresh":
                    if e.get("connect_ms") is not None:
                        connects.setdefault(key, []).append(e["connect_ms"])
                    if e.get("tls_ms") is not None:
                        tlss.setdefault(key, []).append(e["tls_ms"])
            by_tick = {}
            for e in evs:
                if e["ev"] in ("probe", "held", "fresh"):
                    by_tick.setdefault(e["tick"], {})[e["ev"]] = e
            for t in sorted(by_tick):
                x = by_tick[t]
                p = "P" if x.get("probe", {}).get("ok") else "p"
                h = "H" if x.get("held", {}).get("ok") else "h"
                fr = x.get("fresh", {})
                f = "F" if (fr.get("tls_ms") or 10**9) <= 15000 else "f"
                timeline += p + h + f + " "
            print(f"| {variant} | {name} | {gw} | {exit_gw} | ready | {build_s} | {s['probes_ok']}/{ticks} | {s['held_ok']}/{ticks} | {s['fresh_tls_15s']}/{ticks} | {s['fresh_tls_any']}/{ticks} | {s['first_probe_fail'] or '-'} | {held_cell(s, evs)} | `{timeline.strip()}` |")
        else:
            err = (b[0].get("error") if b and not b[0]["ok"] else None) or next((e.get("error") for e in evs if e["ev"] == "ready"), "")
            print(f"| {variant} | {name} | {gw} | {exit_gw} | {s['outcome']} ({err}) | {build_s} | - | - | - | - | - | {held_cell(s, evs)} | |")

    print()
    print("| variant | kind | tunnels | ready | ready and no probe failure in 120 s | probes ok | held ok | fresh TLS <=15 s | fresh TLS <=60 s |")
    print("|---|---|---|---|---|---|---|---|---|")
    for (variant, kind), a in sorted(agg.items()):
        def r(x, y):
            return f"{x}/{y} ({round(100 * x / y) if y else 0}%)"
        print(f"| {variant} | {kind} | {a['n']} | {a['ready']} | {a['alive']} | {r(a['probes_ok'], a['probes'])} | {r(a['held_ok'], a['held'])} | {r(a['f15'], a['fresh'])} | {r(a['f60'], a['fresh'])} |")

    print()
    print("Fresh connections that completed (ms from the dial):")
    print()
    print("| variant | kind | stage | n | min | p25 | p50 | p75 | p90 | max | > 15 s |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for stage, src in (("tcp connect", connects), ("tcp + tls", tlss)):
        for key in sorted(src):
            xs = src[key]
            print(f"| {key[0]} | {key[1]} | {stage} | {len(xs)} | {min(xs)} | {pct(xs,25)} | {pct(xs,50)} | {pct(xs,75)} | {pct(xs,90)} | {max(xs)} | {sum(1 for x in xs if x > 15000)} |")


if __name__ == "__main__":
    main(sys.argv[1:])
