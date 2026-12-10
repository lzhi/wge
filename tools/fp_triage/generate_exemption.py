#!/usr/bin/env python3
"""
Stone Rhino L3 Mirror False-Positive Triage & SecLang Exemption Generator.

Reads JSONL mirror/triage alert records (each line: route, param, rule_id, field_domain,
verified_fp, count) and emits minimal, scoped SecRuleUpdateTargetById + runtime exclusion patches
for CI replay verification prior to EngineSnapshotManager RCU rollout.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path
from typing import Any


def _safe_id_regex(route: str) -> str:
  return re.escape(route)


def _sanitize_comment(text: str) -> str:
  # Strip all control chars (including CR, LF, NUL) so comments can never break into directives.
  cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
  return cleaned.strip()


def _sanitize_seclang_route(route: str) -> str:
  # Remove control characters and escape backslash/quote for SecRule double-quoted operator arg.
  cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", route).strip()
  if not cleaned:
    return ""
  return cleaned.replace("\\", "\\\\").replace('"', '\\"')


def _safe_positive_int(val: Any, default: int = 0) -> int:
  if isinstance(val, bool):
    return default
  try:
    iv = int(val)
  except (TypeError, ValueError):
    return default
  return iv if iv > 0 else default


def generate_exemptions(
    records: list[dict[str, Any]], min_fp_count: int = 3, base_rule_id: int = 995000
) -> str:
  # Aggregate verified FPs by (route, param, rule_id)
  clusters: dict[tuple[str, str, int], dict[str, Any]] = {}
  for rec in records:
    if not isinstance(rec, dict) or not rec.get("verified_fp", False):
      continue
    route = _sanitize_seclang_route(str(rec.get("route", "/")))
    raw_param = str(rec.get("param", "")).strip()
    safe_param = re.sub(r"[^A-Za-z0-9_.\-]", "", raw_param)
    rule_id = _safe_positive_int(rec.get("rule_id", 0), 0)
    count = _safe_positive_int(rec.get("count", 1), 0)
    if not route or not safe_param or rule_id <= 0 or count <= 0:
      continue
    key = (route, safe_param, rule_id)
    entry = clusters.setdefault(
        key,
        {
            "count": 0,
            "domain": _sanitize_comment(str(rec.get("field_domain", "FreeText"))),
            "reason": _sanitize_comment(str(rec.get("reason", "L3 verified benign production traffic"))),
        },
    )
    entry["count"] += count

  lines = [
      "# AUTO-GENERATED L3 Mirror FP Exemption Patch (validate against Golden Attack + 1M Replay CI)",
      "",
  ]
  by_route: dict[str, list[tuple[str, int, dict[str, Any]]]] = collections.defaultdict(list)
  for (route, safe_param, rule_id), meta in sorted(clusters.items()):
    if meta["count"] >= min_fp_count:
      by_route[route].append((safe_param, rule_id, meta))

  rid = base_rule_id
  for route, items in by_route.items():
    lines.append(f"# Route: {_sanitize_comment(route)}")
    for safe_param, target_rule_id, meta in items:
      lines.append(
          f"# FP cluster: count={meta['count']} domain={meta['domain']} reason={meta['reason']}"
      )
      lines.append(
          f'SecRule REQUEST_URI "@beginsWith {route}" '
          f'"id:{rid},phase:1,ctl:ruleRemoveTargetById={target_rule_id};ARGS:{safe_param},'
          f'pass,nolog,t:none"'
      )
      rid += 1
    lines.append("")

  if rid == base_rule_id:
    lines.append("# No verified FP clusters met the minimum threshold.")
  return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
  parser = argparse.ArgumentParser(description="Generate scoped SecLang FP exemptions from JSONL")
  parser.add_argument("input", type=Path, help="Input JSONL file of triaged mirror alerts")
  parser.add_argument("--out", type=Path, help="Output .conf file path")
  parser.add_argument("--min-count", type=int, default=3, help="Minimum verified FP count")
  parser.add_argument("--base-id", type=int, default=995000, help="Base ctl rule ID")
  args = parser.parse_args(argv)

  records: list[dict[str, Any]] = []
  for line in args.input.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line:
      records.append(json.loads(line))

  conf = generate_exemptions(records, min_fp_count=args.min_count, base_rule_id=args.base_id)
  if args.out:
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(conf, encoding="utf-8")
  else:
    print(conf)
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
