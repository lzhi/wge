#!/usr/bin/env python3
"""
Validates WGE ExplainRecord JSONL samples against signal_dictionary_v1.json, C++ header parity,
and security invariants:
  1. Valid UTF-8 & RFC 8259 JSON object with schema_version == 1
  2. Byte length <= 4096 (anti Log-Amplification DoS cap)
  3. All primary_reason_code, evidence[].signal_code, evasion_codes[], redacted_categories[],
     and hints[] exist in signal_dictionary_v1.json
  4. Zero leaked raw test secrets (AKIA..., SuperSecret..., raw CN IDs, raw JWT signatures)
  5. Optional/auto C++ header parity check against src/common/explainability.h
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

_FORBIDDEN_RAW_SECRETS = (
    "AKIAIOSFODNN7EXAMPLE",
    "LTAI5tAbCdEfGhIjKlMn",
    "SuperSecret99",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "11010519491231002X",
    "4532015112830366",
)

_REQUIRED_TOP_LEVEL_KEYS = (
    "schema_version",
    "decision",
    "fingerprint",
    "cross_matrix",
    "session_snapshot",
    "decode_lineage",
    "score_ledger",
    "evidence",
    "evasion_codes",
    "redacted_categories",
    "hints",
    "eval_us",
)


def _check_header_parity(header_path: Path, dictionary: dict) -> list[str]:
  """Verify every reason/signal/evasion/hint literal in explainability.h is in the dictionary."""
  errors: list[str] = []
  text = header_path.read_text(encoding="utf-8")

  valid_reasons = set(dictionary["primary_reason_codes"].keys())
  valid_signals = set(dictionary["signal_codes"].keys())
  valid_evasions = set(dictionary["evasion_codes"].keys())
  valid_hints = set(dictionary["remediation_hint_codes"].keys())

  for m in re.finditer(r'primary_reason_code\s*=\s*"([^"]+)"', text):
    code = m.group(1)
    if code not in valid_reasons:
      errors.append(f"header primary_reason_code '{code}' missing from signal_dictionary_v1.json")

  for m in re.finditer(r'pushUniqueCode\(rec\.evasion_codes,\s*"([^"]+)"\)', text):
    code = m.group(1)
    if code not in valid_evasions:
      errors.append(f"header evasion_code '{code}' missing from signal_dictionary_v1.json")

  for m in re.finditer(r'remediation_hint_codes\.push_back\("([^"]+)"\)', text):
    code = m.group(1)
    if code not in valid_hints:
      errors.append(f"header remediation_hint_code '{code}' missing from signal_dictionary_v1.json")

  # All AST & L1 semantic signal_code returns + explicit atom.signal_code assignments
  sig_prefixes = (
      "sql.ast.",
      "db_sql.ast.",
      "xss.ast.",
      "cmd.ast.",
      "ssti.ast.",
      "mcp.ast.",
      "ssrf.ast.",
      "nosql.ast.",
      "xxe.ast.",
      "deser.ast.",
      "proto.ast.",
      "l1.sqli.",
      "l1.xss.",
      "l1.cmd.",
      "l1.path.",
  )
  for m in re.finditer(r'return\s+"([a-z0-9_]+\.[a-z0-9_.]+)"', text):
    code = m.group(1)
    if code == "ast.signal" or code.startswith(sig_prefixes):
      if code not in valid_signals:
        errors.append(f"header signal_code '{code}' missing from signal_dictionary_v1.json")

  for m in re.finditer(r'atom\.signal_code\s*=\s*"([^"]+)"', text):
    code = m.group(1)
    if code not in valid_signals:
      errors.append(f"header atom.signal_code '{code}' missing from signal_dictionary_v1.json")

  return errors


def validate(dict_path: Path, samples_path: Path, header_path: Path | None = None) -> int:
  dictionary = json.loads(dict_path.read_text(encoding="utf-8"))
  valid_reasons = set(dictionary["primary_reason_codes"].keys())
  valid_signals = set(dictionary["signal_codes"].keys())
  valid_evasions = set(dictionary["evasion_codes"].keys())
  valid_hints = set(dictionary["remediation_hint_codes"].keys())
  valid_dlp = set(dictionary["dlp_categories"].keys())

  if header_path is not None and header_path.is_file():
    parity_errors = _check_header_parity(header_path, dictionary)
    if parity_errors:
      for err in parity_errors:
        print(f"FAIL parity: {err}", file=sys.stderr)
      return 1

  raw_bytes = samples_path.read_bytes()
  try:
    text = raw_bytes.decode("utf-8")
  except UnicodeDecodeError as exc:
    print(f"FAIL: sample JSONL is not valid UTF-8: {exc}", file=sys.stderr)
    return 1

  lines = [l for l in text.splitlines() if l.strip()]
  if not lines:
    print("FAIL: sample JSONL is empty", file=sys.stderr)
    return 1

  for idx, raw_line in enumerate(lines, start=1):
    byte_len = len(raw_line.encode("utf-8"))
    if byte_len > 4096:
      print(f"FAIL line {idx}: exceeds 4096B cap ({byte_len}B)", file=sys.stderr)
      return 1

    for secret in _FORBIDDEN_RAW_SECRETS:
      if secret in raw_line:
        print(f"FAIL line {idx}: leaked unredacted secret '{secret}'!", file=sys.stderr)
        return 1

    rec = json.loads(raw_line)
    if not isinstance(rec, dict):
      print(f"FAIL line {idx}: record is not a JSON object", file=sys.stderr)
      return 1

    for key in _REQUIRED_TOP_LEVEL_KEYS:
      if key not in rec:
        print(f"FAIL line {idx}: missing required top-level key '{key}'", file=sys.stderr)
        return 1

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

    for ec in rec.get("evasion_codes", []):
      if ec not in valid_evasions:
        print(f"FAIL line {idx}: unknown evasion_code '{ec}'", file=sys.stderr)
        return 1

    for rc in rec.get("redacted_categories", []):
      if rc not in valid_dlp:
        print(f"FAIL line {idx}: unknown redacted_category '{rc}'", file=sys.stderr)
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
  parser.add_argument(
      "--header",
      dest="header_path",
      type=Path,
      default=Path("src/common/explainability.h"),
  )
  args = parser.parse_args()
  return validate(args.dict_path, args.samples_path, args.header_path)


if __name__ == "__main__":
  raise SystemExit(main())
