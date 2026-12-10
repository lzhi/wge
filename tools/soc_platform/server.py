#!/usr/bin/env python3
"""
Stone Rhino WGE Production SOC Explainability & L3 Governance Platform Server.

Connects to:
  1. Live C++23 `wge_gateway` (`http://127.0.0.1:18091`) — Real OWASP CRS v4.3.0 + Tri-Engine +
     `EngineSnapshotManager` RCU hot-reload + `SessionRiskTracker` + `DlpScanner`.
  2. Live Quantized ONNX INT8 `l2_sidecar` (`http://127.0.0.1:18080`) — Dual-head INT8
     `wge_prompt_guard_int8.onnx` & `wge_web_grayzone_int8.onnx`.

Exposes:
  - GET  /                   -> Production SOC Explainability UI (`static/index.html`)
  - GET  /healthz            -> Unified stack health check (Gateway + ONNX INT8 L2 + SOC UI)
  - GET  /api/health         -> Detailed telemetry, snapshot generation, CRS rule count & L2 manifest
  - GET  /api/dictionary     -> `docs/explainability_integration_kit/signal_dictionary_v1.json`
  - GET  /api/records        -> Live gateway forensic ring buffer + baseline 35 ExplainRecords
  - POST /api/inspect        -> Live inspection via `wge_gateway /v1/inspect` (with DLP & ONNX INT8 L2)
  - POST /api/reload         -> Zero-downtime RCU rule hot-reload via `wge_gateway /v1/reload`
  - POST /api/l3/auto-govern -> Run 5-stage L3 Closed-Loop Governance Pipeline + RCU publish
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
DICT_PATH = REPO_ROOT / "docs" / "explainability_integration_kit" / "signal_dictionary_v1.json"
SAMPLE_RECORDS_PATH = (
    REPO_ROOT / "docs" / "explainability_integration_kit" / "sample_explain_records_v1.jsonl"
)

sys.path.insert(0, str(REPO_ROOT / "tools" / "l3_control_plane"))
import pipeline as l3_pipeline  # type: ignore  # noqa: E402


def _http_get_json(url: str, timeout: float = 2.5) -> dict[str, Any]:
  req = urllib.request.Request(url, method="GET")
  with urllib.request.urlopen(req, timeout=timeout) as resp:
    return json.loads(resp.read().decode("utf-8"))


def _http_post_json(url: str, body: dict[str, Any], timeout: float = 5.0) -> tuple[int, dict[str, Any]]:
  req = urllib.request.Request(
      url,
      data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
      headers={"Content-Type": "application/json"},
      method="POST",
  )
  try:
    with urllib.request.urlopen(req, timeout=timeout) as resp:
      return resp.status, json.loads(resp.read().decode("utf-8"))
  except urllib.error.HTTPError as exc:
    raw = exc.read().decode("utf-8", errors="replace")
    try:
      return exc.code, json.loads(raw)
    except Exception:
      return exc.code, {"ok": False, "error": raw}


class SocPlatformConfig:
  def __init__(self, gateway_url: str, l2_url: str, repo_root: Path):
    self.gateway_url = gateway_url.rstrip("/")
    self.l2_url = l2_url.rstrip("/")
    self.repo_root = repo_root


def make_handler(cfg: SocPlatformConfig):
  class SocHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
      pass

    def _send(
        self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8"
    ) -> None:
      self.send_response(code)
      self.send_header("Content-Type", ctype)
      self.send_header("Content-Length", str(len(body)))
      self.send_header("Access-Control-Allow-Origin", "*")
      self.send_header("Access-Control-Allow-Headers", "Content-Type")
      self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
      self.end_headers()
      self.wfile.write(body)

    def do_OPTIONS(self) -> None:
      self._send(204, b"")

    def do_GET(self) -> None:
      path = self.path.split("?", 1)[0]
      if path in ("/", "/index.html"):
        self._send(200, STATIC_INDEX.read_bytes(), "text/html; charset=utf-8")
        return

      if path in ("/healthz", "/api/health"):
        gw_ok = False
        l2_ok = False
        gw_info: dict[str, Any] = {}
        l2_info: dict[str, Any] = {}
        try:
          gw_info = _http_get_json(f"{cfg.gateway_url}/healthz")
          gw_ok = bool(gw_info.get("ok"))
        except Exception as exc:
          gw_info = {"ok": False, "error": str(exc)}

        try:
          l2_info = _http_get_json(f"{cfg.l2_url}/v1/status")
          l2_ok = bool(l2_info.get("ok", True))
        except Exception as exc:
          l2_info = {"ok": False, "error": str(exc)}

        resp = {
            "status": "ok" if (gw_ok and l2_ok) else ("degraded" if gw_ok else "down"),
            "ok": gw_ok and l2_ok,
            "engine": "stone_rhino_wge_cpp23_production_gateway",
            "live_cli": gw_ok,
            "worker_alive": gw_ok,
            "gateway_url": cfg.gateway_url,
            "l2_url": cfg.l2_url,
            "snapshot_version": gw_info.get("snapshot_version", 0),
            "reload_success_count": gw_info.get("reload_success_count", 0),
            "reload_failure_count": gw_info.get("reload_failure_count", 0),
            "crs_version": gw_info.get("crs_version", "OWASP_CRS_v4.3.0"),
            "crs_inbound_rules": gw_info.get("loaded_rules", 0),
            "worker_rss_kb": gw_info.get("rss_kb", 0),
            "gateway_metrics": gw_info.get("metrics", {}),
            "l2_online": l2_ok,
            "l2_backend": l2_info.get("backend", "onnxruntime_int8" if l2_ok else "unavailable"),
            "l2_models": l2_info.get("models", {}),
        }
        self._send(200, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
        return

      if path == "/api/dictionary":
        self._send(200, DICT_PATH.read_bytes())
        return

      if path == "/api/records":
        records: list[dict[str, Any]] = []
        # Prepend live forensic ring-buffer inspections from wge_gateway
        try:
          recent = _http_get_json(f"{cfg.gateway_url}/v1/audit/recent?limit=50")
          for rec in recent.get("records", []):
            if isinstance(rec, dict) and "decision" in rec:
              records.append(rec)
        except Exception:
          pass

        seen_ids = {r.get("request_id") for r in records if isinstance(r, dict)}
        if SAMPLE_RECORDS_PATH.is_file():
          for line in SAMPLE_RECORDS_PATH.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s:
              obj = json.loads(s)
              if obj.get("request_id") not in seen_ids:
                records.append(obj)
        self._send(200, json.dumps(records, ensure_ascii=False).encode("utf-8"))
        return

      self._send(404, b'{"ok":false,"error":"not_found"}')

    def do_POST(self) -> None:
      path = self.path.split("?", 1)[0]
      length = max(0, min(int(self.headers.get("Content-Length", "0")), 524288))
      raw = self.rfile.read(length) if length > 0 else b"{}"
      try:
        req = json.loads(raw.decode("utf-8"))
        if not isinstance(req, dict):
          raise ValueError("JSON body must be an object")
      except Exception as exc:
        self._send(400, json.dumps({"ok": False, "error": str(exc)}).encode("utf-8"))
        return

      if path == "/api/inspect":
        gw_req = {
            "req_id": str(req.get("request_id") or req.get("req_id") or "soc-live"),
            "route_id": str(req.get("route_id", "POST /api/v1/sandbox")),
            "protocol": str(req.get("protocol", "http")),
            "field_name": str(req.get("field_name", "q")),
            "field_type": str(req.get("field_type", "Any")),
            "lang": str(req.get("lang", "any")),
            "crs_mode": str(req.get("crs_mode", "live_pl4")),
            "rule_score": int(req.get("rule_score", 0)),
            "rule_id": int(req.get("rule_id", 0)),
            "probing_60s": int(req.get("probing_60s", 0)),
            "error_oracle": int(req.get("error_oracle", 0)),
            "id_enum_vel": int(req.get("id_enum_vel", 0)),
            "l2_mode": req.get("l2_mode", 4),
            "fail_closed": bool(req.get("fail_closed", False)),
            "dlp_mode": str(req.get("dlp_mode", "none")),
            "payload": "" if req.get("payload") is None else str(req.get("payload")),
        }
        code, gw_resp = _http_post_json(f"{cfg.gateway_url}/v1/inspect", gw_req)
        if "explain" in gw_resp and isinstance(gw_resp["explain"], dict):
          explain_obj = dict(gw_resp["explain"])
          explain_obj["_gateway_meta"] = {
              "snapshot_version": gw_resp.get("snapshot_version"),
              "http_status": gw_resp.get("http_status"),
              "session_risk": gw_resp.get("session_risk"),
              "dlp": gw_resp.get("dlp"),
          }
          self._send(code, json.dumps(explain_obj, ensure_ascii=False).encode("utf-8"))
        else:
          self._send(code, json.dumps(gw_resp, ensure_ascii=False).encode("utf-8"))
        return

      if path == "/api/reload":
        code, gw_resp = _http_post_json(f"{cfg.gateway_url}/v1/reload", req)
        self._send(code, json.dumps(gw_resp, ensure_ascii=False).encode("utf-8"))
        return

      if path == "/api/l3/auto-govern":
        try:
          traffic = req.get("traffic")
          if not isinstance(traffic, list) or not traffic:
            traffic = l3_pipeline.build_synthetic_mirror_traffic()
          publish = bool(req.get("publish_reload", True))
          with tempfile.TemporaryDirectory(prefix="wge_soc_l3_") as tmp:
            summary = l3_pipeline.run_pipeline(
                traffic_records=traffic,
                work_dir=Path(tmp),
                repo_root=cfg.repo_root,
                gateway_url=cfg.gateway_url,
                publish_reload=publish,
                persist_reload=False,
                max_fpr=float(req.get("max_fpr", 0.01)),
                min_samples=int(req.get("min_samples", 4)),
            )
          self._send(200, json.dumps(summary, ensure_ascii=False).encode("utf-8"))
        except Exception as exc:
          self._send(400, json.dumps({"ok": False, "error": str(exc)}).encode("utf-8"))
        return

      self._send(404, b'{"ok":false,"error":"not_found"}')

  return SocHandler


def main() -> int:
  ap = argparse.ArgumentParser(description="Stone Rhino WGE Production SOC Platform Server")
  ap.add_argument("--host", default="127.0.0.1")
  ap.add_argument("--port", type=int, default=18090)
  ap.add_argument(
      "--gateway-url",
      default="http://127.0.0.1:18091",
      help="URL of live C++23 wge_gateway",
  )
  ap.add_argument(
      "--l2-url",
      default="http://127.0.0.1:18080",
      help="URL of live ONNX INT8 l2_sidecar",
  )
  ap.add_argument("--repo-root", type=Path, default=REPO_ROOT)
  args = ap.parse_args()

  if not STATIC_INDEX.is_file():
    print(f"Missing static UI file: {STATIC_INDEX}", file=sys.stderr)
    return 1

  cfg = SocPlatformConfig(args.gateway_url, args.l2_url, args.repo_root)
  srv = ThreadingHTTPServer((args.host, args.port), make_handler(cfg))
  print(
      f"[wge_soc_platform] Listening on http://{args.host}:{args.port} "
      f"(gateway={cfg.gateway_url} l2={cfg.l2_url})",
      flush=True,
  )
  try:
    srv.serve_forever()
  except KeyboardInterrupt:
    pass
  finally:
    srv.server_close()
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
