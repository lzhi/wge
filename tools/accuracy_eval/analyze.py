#!/usr/bin/env python3
"""Summarize tri_engine_eval.cc output into per-class detection / FPR tables with Wilson CIs.

Usage: python3 tools/accuracy_eval/analyze.py results.tsv [--include-contam] [--dump-misses N]

Layers reported (all from the same run):
  AST   : syntax verdict alone  (block = breakout && conf>=70; gray = suspicious/breakout or conf>=20)
  L1    : field-aware L1 micro-semantic score alone (block >= 70; gray >= 20)
  FUSED : actual TriEngineDecisionMatrix route (block = BlockHighConfidence; gray = GrayZone)
"""
import collections
import math
import sys


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (c - r) / d), min(1.0, (c + r) / d))


def fmt(k, n):
    if n == 0:
        return "-"
    lo, hi = wilson(k, n)
    return f"{100*k/n:5.1f}% [{100*lo:4.1f}-{100*hi:4.1f}]"


def layers(r):
    syn_ctx, syn_conf, l1, route = int(r["syn_ctx"]), int(r["syn_conf"]), int(r["l1"]), int(r["route"])
    ast_b = syn_ctx in (2, 3) and syn_conf >= 70
    ast_g = ast_b or syn_ctx >= 1 or syn_conf >= 20
    return {
        "AST": (ast_b, ast_g),
        "L1": (l1 >= 70, l1 >= 20),
        "FUSED": (route == 2, route >= 1),
    }


def main():
    path = sys.argv[1]
    include_contam = "--include-contam" in sys.argv
    dump = 0
    if "--dump-misses" in sys.argv:
        dump = int(sys.argv[sys.argv.index("--dump-misses") + 1])
    rows = []
    with open(path) as f:
        hdr = f.readline().rstrip("\n").split("\t")
        for line in f:
            rows.append(dict(zip(hdr, line.rstrip("\n").split("\t"))))
    if not include_contam:
        rows = [r for r in rows if r["contam"] == "0"]

    # ---- attacks ----
    groups = collections.defaultdict(list)
    for r in rows:
        if r["label"] != "1":
            continue
        heldout = "crs" if r["src"] == "crs" else "heldout"
        groups[(heldout, r["cls"], r["field"])].append(r)
    print("## Attacks (detection rate; Wilson 95% CI)\n")
    print("| set | class | field | n | AST block | L1 block | FUSED block | FUSED block+gray |")
    print("|---|---|---|---:|---:|---:|---:|---:|")
    tot = collections.Counter()
    for key in sorted(groups):
        g = groups[key]
        n = len(g)
        c = collections.Counter()
        for r in g:
            L = layers(r)
            for name, (b, gr) in L.items():
                c[name + "_b"] += b
                c[name + "_g"] += gr
        if key[2] == "any":
            for k_, v in c.items():
                tot[(key[0], k_)] += v
            tot[(key[0], "n")] += n
        print(f"| {key[0]} | {key[1]} | {key[2]} | {n} | {fmt(c['AST_b'], n)} | {fmt(c['L1_b'], n)} | "
              f"{fmt(c['FUSED_b'], n)} | {fmt(c['FUSED_g'], n)} |")
    for s in ("heldout", "crs"):
        n = tot[(s, "n")]
        print(f"| **{s} total** | all | any | {n} | {fmt(tot[(s,'AST_b')], n)} | {fmt(tot[(s,'L1_b')], n)} | "
              f"{fmt(tot[(s,'FUSED_b')], n)} | {fmt(tot[(s,'FUSED_g')], n)} |")

    # ---- benign ----
    bg = collections.defaultdict(list)
    for r in rows:
        if r["label"] != "0":
            continue
        bg[(r["cls"], r["field"])].append(r)
    print("\n## Benign (false-positive rate; Wilson 95% CI)\n")
    print("| class | field | n | AST block | L1 block | FUSED block | FUSED gray-or-block |")
    print("|---|---|---:|---:|---:|---:|---:|")
    btot = collections.defaultdict(collections.Counter)
    for key in sorted(bg):
        g = bg[key]
        n = len(g)
        c = collections.Counter()
        for r in g:
            for name, (b, gr) in layers(r).items():
                c[name + "_b"] += b
                c[name + "_g"] += gr
        nat = "natural" if True else ""
        print(f"| {key[0]} | {key[1]} | {n} | {fmt(c['AST_b'], n)} | {fmt(c['L1_b'], n)} | "
              f"{fmt(c['FUSED_b'], n)} | {fmt(c['FUSED_g'], n)} |")
        for k_, v in c.items():
            btot[key[1]][k_] += v
        btot[key[1]]["n"] += n
    for fld, c in sorted(btot.items()):
        n = c["n"]
        print(f"| **total** | {fld} | {n} | {fmt(c['AST_b'], n)} | {fmt(c['L1_b'], n)} | "
              f"{fmt(c['FUSED_b'], n)} | {fmt(c['FUSED_g'], n)} |")

    if dump:
        import random
        rnd = random.Random(1)
        print("\n## Sample misses (FUSED pass, field any)\n")
        by = collections.defaultdict(list)
        for r in rows:
            if r["label"] == "1" and r["field"] == "any" and r["route"] == "0":
                by[(r["src"], r["cls"])].append(r["id"])
        for k_, ids in sorted(by.items()):
            print(k_, len(ids), rnd.sample(ids, min(dump, len(ids))))
        print("\n## False positives (FUSED block)\n")
        by = collections.defaultdict(list)
        for r in rows:
            if r["label"] == "0" and r["route"] == "2":
                by[(r["cls"], r["field"])].append(r["id"])
        for k_, ids in sorted(by.items()):
            print(k_, len(ids), ids[:dump])


if __name__ == "__main__":
    main()
