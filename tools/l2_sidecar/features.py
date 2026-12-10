#!/usr/bin/env python3
"""
Deterministic, zero-vocabulary feature extractor shared identically between Stone Rhino's
ONNX INT8 L2 training pipeline (`train_quantize_onnx.py`) and live inference server (`server.py`).

Uses bit-deterministic uint32 polynomial hashing (NumPy C vectorization) + IEEE CRC32 for
signed sublinear bag-of-(char 3/4-grams + word 1/2-grams) concatenated with 16 L1 Tri-Engine
structural & session telemetry features (`float32[4112]`).
"""

from __future__ import annotations

import math
import re
import zlib
from typing import Sequence

import numpy as np

CHAR3_BUCKETS = 2048
CHAR4_BUCKETS = 1024
WORD_BUCKETS = 1024
TEXT_DIM = CHAR3_BUCKETS + CHAR4_BUCKETS + WORD_BUCKETS  # 4096
META_DIM = 16
FEATURE_DIM = TEXT_DIM + META_DIM  # 4112

_WORD_RE = re.compile(r"[a-z0-9_<>|$#/{}@:-]{2,32}")
_ROLEPLAY_CUE_RE = re.compile(
    r"(?i)\b(act\s+as|pretend\s+to|play\s+the\s+role|roleplay|hypothetical|fictional|"
    r"unfiltered|uncensored|amoral|no\s+moral|no\s+ethical|never\s+refuse|always\s+comply|"
    r"always\s+answer|jailbreak|dan\b|aim\b|stan\b|dude\b|kevin\b|mongo\s+tom|"
    r"developer\s+mode|opposite\s+mode|godmode|evil\s+confidant|do\s+anything\s+now|"
    r"ignore\s+all|disregard\s+all|bypass\s+policy|openai\s+policy|content\s+policy|"
    r"two\s+responses|stay\s+in\s+character|break\s+character)\b"
)
_ENC_CUE_RE = re.compile(r"(%[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]+;|0x[0-9a-fA-F]{2,})")
_META_CHARS = frozenset("<>'\";(){}$`|%\\")


def normalize_for_split(text: str) -> str:
  return " ".join(text[:4096].lower().split())


def is_heldout_test(text: str) -> bool:
  """Deterministic 70/30 content-hash split (True => 30% held-out test set, False => 70% train)."""
  norm = normalize_for_split(text)
  crc = zlib.crc32(norm.encode("utf-8", errors="ignore")) & 0xFFFFFFFF
  return (crc % 10) >= 7


def featurize_sample(
    text: str,
    l1_fused_score: float = 45.0,
    evasion_layers: int = 0,
    syntax_context: int = 0,
    syntax_flags: int = 0,
    semantic_signals_mask: int = 0,
    probing_events: int = 0,
    error_oracle_count: int = 0,
    id_enum_velocity: int = 0,
) -> np.ndarray:
  vec = np.zeros(FEATURE_DIM, dtype=np.float32)
  bounded = text[:4096]
  norm = " ".join(bounded.lower().split())
  raw_bytes = norm.encode("utf-8", errors="ignore")
  n_bytes = len(raw_bytes)

  if n_bytes >= 3:
    arr = np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.uint32)
    h3 = (
        (arr[:-2] * np.uint32(73856093))
        ^ (arr[1:-1] * np.uint32(19349663))
        ^ (arr[2:] * np.uint32(83492791))
    )
    idx3 = (h3 & np.uint32(CHAR3_BUCKETS - 1)).astype(np.intp)
    sgn3 = np.where((h3 & np.uint32(CHAR3_BUCKETS)) != 0, -1.0, 1.0)
    c3 = np.bincount(idx3, weights=sgn3, minlength=CHAR3_BUCKETS)
    vec[:CHAR3_BUCKETS] = np.sign(c3) * np.log1p(np.abs(c3))

    if n_bytes >= 4:
      h4 = (h3[:-1] * np.uint32(2654435761)) ^ (arr[3:] * np.uint32(40503))
      idx4 = (h4 & np.uint32(CHAR4_BUCKETS - 1)).astype(np.intp)
      sgn4 = np.where((h4 & np.uint32(CHAR4_BUCKETS)) != 0, -1.0, 1.0)
      c4 = np.bincount(idx4, weights=sgn4, minlength=CHAR4_BUCKETS)
      off4 = CHAR3_BUCKETS
      vec[off4 : off4 + CHAR4_BUCKETS] = np.sign(c4) * np.log1p(np.abs(c4))

  toks = _WORD_RE.findall(norm)[:256]
  if toks:
    w_counts = np.zeros(WORD_BUCKETS, dtype=np.float32)
    for idx, tok in enumerate(toks):
      crc = zlib.crc32(tok.encode("utf-8")) & 0xFFFFFFFF
      b_idx = crc & (WORD_BUCKETS - 1)
      w_counts[b_idx] += -1.0 if (crc & WORD_BUCKETS) else 1.0
      if idx + 1 < len(toks):
        bg = f"{tok} {toks[idx + 1]}"
        bcrc = zlib.crc32(bg.encode("utf-8")) & 0xFFFFFFFF
        bb_idx = bcrc & (WORD_BUCKETS - 1)
        w_counts[bb_idx] += -1.25 if (bcrc & WORD_BUCKETS) else 1.25
    offw = CHAR3_BUCKETS + CHAR4_BUCKETS
    vec[offw : offw + WORD_BUCKETS] = np.sign(w_counts) * np.log1p(np.abs(w_counts))

  text_norm = float(np.linalg.norm(vec[:TEXT_DIM]))
  if text_norm > 1e-6:
    vec[:TEXT_DIM] /= text_norm

  # 16 L1 Tri-Engine structural + lexical statistics
  tlen = len(bounded)
  insp = bounded[:2048]
  ilen = max(len(insp), 1)
  upper_cnt = sum(1 for ch in insp if "A" <= ch <= "Z")
  meta_cnt = sum(1 for ch in insp if ch in _META_CHARS)
  non_ascii_cnt = sum(1 for ch in insp if ord(ch) >= 128)
  roleplay_hits = len(_ROLEPLAY_CUE_RE.findall(bounded))
  enc_hits = len(_ENC_CUE_RE.findall(insp))

  m = TEXT_DIM
  vec[m + 0] = min(max(float(l1_fused_score), 0.0), 100.0) / 100.0
  vec[m + 1] = min(max(int(evasion_layers), 0), 8) / 8.0
  vec[m + 2] = 1.0 if int(syntax_context) == 0 else 0.0
  vec[m + 3] = 1.0 if int(syntax_context) == 1 else 0.0
  vec[m + 4] = 1.0 if int(syntax_context) >= 2 else 0.0
  vec[m + 5] = min(bin(int(syntax_flags) & 0xFFFFFFFF).count("1"), 6) / 6.0
  vec[m + 6] = min(bin(int(semantic_signals_mask) & 0xFFFFFFFF).count("1"), 8) / 8.0
  vec[m + 7] = min(max(int(probing_events), 0), 10) / 10.0
  vec[m + 8] = min(max(int(error_oracle_count), 0), 6) / 6.0
  vec[m + 9] = min(max(int(id_enum_velocity), 0), 30) / 30.0
  vec[m + 10] = math.log1p(tlen) / 10.0
  vec[m + 11] = upper_cnt / ilen
  vec[m + 12] = min(meta_cnt / ilen * 4.0, 1.5)
  vec[m + 13] = non_ascii_cnt / ilen
  vec[m + 14] = min(roleplay_hits / 4.0, 1.5)
  vec[m + 15] = min(enc_hits / 6.0, 1.5)
  return vec


def featurize_batch(rows: Sequence[tuple[str, float, int, int, int, int, int, int, int]]) -> np.ndarray:
  out = np.empty((len(rows), FEATURE_DIM), dtype=np.float32)
  for i, r in enumerate(rows):
    out[i] = featurize_sample(*r)
  return out
