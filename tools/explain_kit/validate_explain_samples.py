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
    "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
)

_FORBIDDEN_SECRET_PATTERNS = (
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("openai_key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9]{20,}")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # Signed 3-part JWT (non-empty signature; alg:none empty-sig attack tokens are allowed)
    ("signed_jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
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

    for pname, pat in _FORBIDDEN_SECRET_PATTERNS:
      if pat.search(raw_line):
        print(f"FAIL line {idx}: leaked unredacted {pname} matching pattern!", file=sys.stderr)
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

    rid = rec.get("request_id", f"line-{idx}")
    dec = rec["decision"]
    cm = rec["cross_matrix"]

    reason = dec["primary_reason_code"]
    if reason not in valid_reasons:
      print(f"FAIL line {idx} ({rid}): unknown primary_reason_code '{reason}'", file=sys.stderr)
      return 1

    # Invariant 1: Exact score_ledger accounting (sum(delta) == l1_fused_score, tolerance 0)
    ledger = rec.get("score_ledger", [])
    fused = dec["l1_fused_score"]
    ledger_sum = sum(int(entry.get("delta", 0)) for entry in ledger)
    if ledger_sum != fused:
      print(
          f"FAIL line {idx} ({rid}): score_ledger delta sum ({ledger_sum}) != l1_fused_score ({fused})",
          file=sys.stderr,
      )
      return 1
    for entry in ledger:
      if entry.get("source") == "Tier4L2Model" and int(entry.get("delta", 0)) != 0:
        print(
            f"FAIL line {idx} ({rid}): Tier4L2Model ledger entry has non-zero delta ({entry.get('delta')})",
            file=sys.stderr,
        )
        return 1
    if "fusion" in rec and not rec["fusion"].get("replay_ok", False):
      print(f"FAIL line {idx} ({rid}): fusion.replay_ok is False", file=sys.stderr)
      return 1

    # Invariant 2: matched_rule_id must correspond to an active rule/CVE/contract signal
    matched_rule_id = int(rec.get("matched_rule_id", 0))
    reason_flags = int(str(dec.get("reason_flags", "0x0")), 16)
    has_rule_or_t01 = (int(cm.get("rule", 0)) > 0) or ((reason_flags & 0x6) != 0)
    if matched_rule_id != 0 and not has_rule_or_t01:
      print(
          f"FAIL line {idx} ({rid}): matched_rule_id={matched_rule_id} set while cross_matrix.rule=0 and no Tier0/Tier1 short-circuit",
          file=sys.stderr,
      )
      return 1

    # Invariant 3: Evidence signals in dictionary & byte offsets consistent with snippet window
    for ev_idx, ev in enumerate(rec.get("evidence", [])):
      sc = ev.get("signal_code")
      if sc not in valid_signals:
        print(f"FAIL line {idx} ({rid}): unknown signal_code '{sc}'", file=sys.stderr)
        return 1
      if ev.get("source") in ("Tier2SyntaxAst", "Tier3L1Semantic", "Tier3SessionBehavior"):
        if int(ev.get("rule_id", 0)) != 0:
          print(
              f"FAIL line {idx} ({rid}): non-rule evidence[{ev_idx}] ({ev.get('source')}) has non-zero rule_id={ev.get('rule_id')}",
              file=sys.stderr,
          )
          return 1
      off = int(ev.get("offset", 0))
      ln = int(ev.get("length", 0))
      sn_start = int(ev.get("snippet_start", 0))
      sn_bytes = len(str(ev.get("snippet", "")).encode("utf-8"))
      if off < 0 or ln < 0 or sn_start < 0 or sn_start > off:
        print(
            f"FAIL line {idx} ({rid}): evidence[{ev_idx}] invalid offset/snippet_start (offset={off}, len={ln}, snippet_start={sn_start})",
            file=sys.stderr,
        )
        return 1
      if sn_bytes > 0 and (off - sn_start) > sn_bytes:
        print(
            f"FAIL line {idx} ({rid}): evidence[{ev_idx}] offset {off} out of snippet bounds (snippet_start={sn_start}, snippet_bytes={sn_bytes})",
            file=sys.stderr,
        )
        return 1

    for ec in rec.get("evasion_codes", []):
      if ec not in valid_evasions:
        print(f"FAIL line {idx} ({rid}): unknown evasion_code '{ec}'", file=sys.stderr)
        return 1

    for rc in rec.get("redacted_categories", []):
      if rc not in valid_dlp:
        print(f"FAIL line {idx} ({rid}): unknown redacted_category '{rc}'", file=sys.stderr)
        return 1

    for h in rec.get("hints", []):
      if h not in valid_hints:
        print(f"FAIL line {idx} ({rid}): unknown remediation hint '{h}'", file=sys.stderr)
        return 1

    # Invariant 4: Optional crs_eval consistency with cross_matrix.rule & matched_rule_id
    if "crs_eval" in rec:
      ce = rec["crs_eval"]
      if not isinstance(ce, dict):
        print(f"FAIL line {idx} ({rid}): crs_eval must be a JSON object", file=sys.stderr)
        return 1
      mode = ce.get("mode", "")
      if mode not in ("live_pl4", "live_pl3", "live_pl2", "live_pl1", "manual", "non_http"):
        print(f"FAIL line {idx} ({rid}): invalid crs_eval.mode '{mode}'", file=sys.stderr)
        return 1
      if int(ce.get("norm_score", -1)) != int(cm.get("rule", -2)):
        print(
            f"FAIL line {idx} ({rid}): crs_eval.norm_score ({ce.get('norm_score')}) != cross_matrix.rule ({cm.get('rule')})",
            file=sys.stderr,
        )
        return 1
      crs_act = ce.get("crs_only_action")
      if crs_act not in ("ALLOW", "BLOCK"):
        print(f"FAIL line {idx} ({rid}): invalid crs_eval.crs_only_action '{crs_act}'", file=sys.stderr)
        return 1
      if mode.startswith("live_pl"):
        p1, p2, p3, p4 = (
            int(ce.get("raw_pl1", 0)),
            int(ce.get("raw_pl2", 0)),
            int(ce.get("raw_pl3", 0)),
            int(ce.get("raw_pl4", 0)),
        )
        if not (0 <= p1 <= p2 <= p3 <= p4):
          print(
              f"FAIL line {idx} ({rid}): non-monotonic CRS PL scores ({p1}, {p2}, {p3}, {p4})",
              file=sys.stderr,
          )
          return 1
        active_raw = int(ce.get("active_raw", 0))
        thresh = int(ce.get("threshold", 5))
        exp_act = "BLOCK" if active_raw >= thresh else "ALLOW"
        if crs_act != exp_act:
          print(
              f"FAIL line {idx} ({rid}): crs_only_action={crs_act} disagrees with active_raw={active_raw} vs threshold={thresh}",
              file=sys.stderr,
          )
          return 1
        mrules = ce.get("matched_rules", [])
        if active_raw > 0:
          if int(ce.get("matched_count", 0)) < 1 or not mrules:
            print(
                f"FAIL line {idx} ({rid}): active_raw={active_raw} > 0 but matched_rules is empty",
                file=sys.stderr,
            )
            return 1
          if matched_rule_id != int(mrules[0].get("id", 0)):
            print(
                f"FAIL line {idx} ({rid}): matched_rule_id={matched_rule_id} != top CRS matched_rules[0].id={mrules[0].get('id')}",
                file=sys.stderr,
            )
            return 1
        else:
          if int(ce.get("matched_count", 0)) != 0 or matched_rule_id != 0:
            print(
                f"FAIL line {idx} ({rid}): active_raw=0 but matched_count={ce.get('matched_count')} or matched_rule_id={matched_rule_id}",
                file=sys.stderr,
            )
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
