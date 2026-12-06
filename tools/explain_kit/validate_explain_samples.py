#!/usr/bin/env python3
"""
Validates WGE ExplainRecord JSONL samples against signal_dictionary_v1.json and security invariants:
  1. Valid JSON object with schema_version == 1
  2. Byte length <= 4096 (anti Log-Amplification DoS cap)
  3. All primary_reason_code, evidence[].signal_code, and hints[] exist in signal_dictionary_v1.json
  4. Zero leaked raw test secrets (AKIA..., SuperSecret..., raw CN IDs, raw JWT signatures)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_FORBIDDEN_RAW_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE",
    "LTAI5tAbCdEfGhIjKlMn",
    "SuperSecret99",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "11010519491231002X",
)


def validate(dict_path: Path, samples_path: Path) -> int:
  dictionary = json.loads(dict_path.read_text(encoding="utf-8"))
  valid_reasons = set(dictionary["primary_reason_codes"].keys())
  valid_signals = set(dictionary["signal_codes"].keys())
  valid_hints = set(dictionary["remediation_hint_codes"].keys())

  lines = [l for l in samples_path.read_text(encoding="utf-8").splitlines() if l.strip()]
  if not lines:
    print("FAIL: sample JSONL is empty", file=sys.stderr)
    return 1

  for idx, raw_line in enumerate(lines, start=1):
    if len(raw_line.encode("utf-8")) > 4096:
      print(f"FAIL line {idx}: exceeds 4096B cap ({len(raw_line)}B)", file=sys.stderr)
      return 1

    for secret in _FORBIDDEN_RAW_SECRETS:
      if secret in raw_line:
        print(f"FAIL line {idx}: leaked unredacted secret '{secret}'!", file=sys.stderr)
        return 1

    rec = json.loads(raw_line)
    if rec.get("schema_version") != 1:
      print(f"FAIL line {idx}: invalid schema_version {rec.get('schema_version')}", file=sys.stderr)
      return 1

    reason = rec["decision"]["primary_reason_code"]
    if reason not in valid_reasons:
      print(f"FAIL line {idx}: unknown primary_reason_code '{reason}'", file=sys.stderr)
      return 1

    for ev in rec.get("evidence", []):
      sc = ev.get("signal_code")
      if sc not in valid_signals:
        print(f"FAIL line {idx}: unknown signal_code '{sc}'", file=sys.stderr)
        return 1

    for h in rec.get("hints", []):
      if h not in valid_hints:
        print(f"FAIL line {idx}: unknown remediation hint '{h}'", file=sys.stderr)
        return 1

  print(f"EXPLAIN_KIT_VALIDATION_OK records={len(lines)} dict_signals={len(valid_signals)}")
  return 0


def main() -> int:
  parser = argparse.ArgumentParser(description="Validate WGE ExplainRecord JSONL samples")
  parser.add_argument(
      "--dict",
      dest="dict_path",
      type=Path,
      default=Path("docs/explainability_integration_kit/signal_dictionary_v1.json"),
  )
  parser.add_argument(
      "--samples",
      dest="samples_path",
      type=Path,
      default=Path("docs/explainability_integration_kit/sample_explain_records_v1.jsonl"),
  )
  args = parser.parse_args()
  return validate(args.dict_path, args.samples_path)


if __name__ == "__main__":
  raise SystemExit(main())
