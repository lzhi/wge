#!/usr/bin/env python3
"""
Stone Rhino WGE Schema Compiler (OpenAPI 3.x & AI-MCP tools/list -> FieldContract C++23 + SecLang++)

Zero external dependencies (Python 3 stdlib only).
Maps OpenAPI 3.x endpoints and MCP tool inputSchemas into:
  1. C++23 Wge::Common::EndpointContract registration headers (Tier 0 Positive Security)
  2. SecLang++ rules combining t:autoDecode + @syntaxAst + @semanticScore with FreeText /
     CodeOrPrompt false-positive suppression.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CompiledField:
  name: str
  cpp_field_type: str
  required: bool = False
  min_len: int = 0
  max_len: int = 4096
  min_int: int | None = None
  max_int: int | None = None
  enum_values: list[str] = field(default_factory=list)


@dataclass
class CompiledEndpoint:
  endpoint_id: str
  method: str
  path: str
  protocol: str  # "http" | "mcp"
  allow_unknown_fields: bool = False
  fields: list[CompiledField] = field(default_factory=list)


_CODE_PROMPT_HINTS = (
    "prompt",
    "message",
    "messages",
    "content",
    "code",
    "sql",
    "query_text",
    "script",
    "markdown",
    "system_instruction",
)
_FREE_TEXT_HINTS = (
    "comment",
    "description",
    "bio",
    "note",
    "notes",
    "summary",
    "body",
    "title",
    "review",
    "feedback",
)


def _infer_field_type(name: str, schema: dict[str, Any]) -> tuple[str, list[str]]:
  low_name = name.lower()
  if "enum" in schema and isinstance(schema["enum"], list) and schema["enum"]:
    return "FieldType::Enum", [str(v) for v in schema["enum"]]

  st = schema.get("type", "string")
  fmt = str(schema.get("format", "")).lower()

  if st == "integer":
    minimum = schema.get("minimum")
    if isinstance(minimum, (int, float)) and minimum >= 0:
      return "FieldType::UInt64", []
    return "FieldType::Int64", []

  if st == "string":
    if fmt == "uuid":
      return "FieldType::Uuid", []
    if fmt == "email":
      return "FieldType::Email", []
    if fmt in ("date", "date-time"):
      return "FieldType::Iso8601DateTime", []
    if fmt == "ipv4":
      return "FieldType::Ipv4", []
    if fmt in ("hex", "byte") or low_name.endswith("_hex") or low_name.endswith("_sha256"):
      return "FieldType::Hex", []

    # Domain hints for false-positive suppression
    if schema.get("x-wge-domain") == "code_or_prompt" or any(
        h in low_name for h in _CODE_PROMPT_HINTS
    ):
      return "FieldType::CodeOrPrompt", []
    if schema.get("x-wge-domain") == "free_text" or any(h in low_name for h in _FREE_TEXT_HINTS):
      return "FieldType::FreeText", []

    pattern = str(schema.get("pattern", ""))
    if pattern in ("^[A-Za-z0-9]+$", "^[a-zA-Z0-9]+$"):
      return "FieldType::AsciiAlnum", []

  return "FieldType::Any", []


_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_UINT64_MAX = (1 << 64) - 1
_MAX_LEN_CAP = 1 << 20  # 1 MiB safe contract cap


def _opt_int(val: Any) -> int | None:
  if isinstance(val, bool) or not isinstance(val, int):
    return None
  return val


def _safe_len(val: Any, default: int) -> int:
  if isinstance(val, bool):
    return default
  try:
    iv = int(val)
  except (TypeError, ValueError):
    return default
  return max(0, min(_MAX_LEN_CAP, iv))


def _compile_object_props(
    schema: dict[str, Any], required_set: set[str] | None = None
) -> list[CompiledField]:
  props = schema.get("properties", {})
  if not isinstance(props, dict):
    return []
  raw_req = schema.get("required", [])
  req = set(str(x) for x in raw_req) if isinstance(raw_req, list) else set()
  if required_set:
    req |= required_set

  fields: list[CompiledField] = []
  for prop_name, prop_schema in props.items():
    if not isinstance(prop_schema, dict):
      continue
    ftype, enum_vals = _infer_field_type(prop_name, prop_schema)
    min_len = _safe_len(prop_schema.get("minLength", 0), 0)
    default_max = 16384 if ftype in ("FieldType::FreeText", "FieldType::CodeOrPrompt") else 4096
    max_len = _safe_len(prop_schema.get("maxLength", default_max), default_max)
    min_int = _opt_int(prop_schema.get("minimum"))
    max_int = _opt_int(prop_schema.get("maximum"))
    fields.append(
        CompiledField(
            name=prop_name,
            cpp_field_type=ftype,
            required=(prop_name in req),
            min_len=min_len,
            max_len=max_len,
            min_int=min_int,
            max_int=max_int,
            enum_values=enum_vals,
        )
    )
  return fields


def parse_openapi(doc: dict[str, Any]) -> list[CompiledEndpoint]:
  endpoints: list[CompiledEndpoint] = []
  paths = doc.get("paths", {})
  for path, path_item in paths.items():
    if not isinstance(path_item, dict):
      continue
    for method in ("get", "post", "put", "patch", "delete"):
      op = path_item.get(method)
      if not isinstance(op, dict):
        continue
      fields: list[CompiledField] = []
      seen: set[str] = set()

      for param in op.get("parameters", []):
        if not isinstance(param, dict) or "name" not in param:
          continue
        pname = str(param["name"])
        pschema = param.get("schema", {}) if isinstance(param.get("schema"), dict) else {}
        ftype, enum_vals = _infer_field_type(pname, pschema)
        fields.append(
            CompiledField(
                name=pname,
                cpp_field_type=ftype,
                required=bool(param.get("required", False)),
                min_len=_safe_len(pschema.get("minLength", 0), 0),
                max_len=_safe_len(pschema.get("maxLength", 1024), 1024),
                min_int=_opt_int(pschema.get("minimum")),
                max_int=_opt_int(pschema.get("maximum")),
                enum_values=enum_vals,
            )
        )
        seen.add(pname)

      req_body = op.get("requestBody", {})
      if isinstance(req_body, dict):
        content = req_body.get("content", {})
        app_json = content.get("application/json", {}) if isinstance(content, dict) else {}
        body_schema = app_json.get("schema", {}) if isinstance(app_json, dict) else {}
        if isinstance(body_schema, dict):
          for cf in _compile_object_props(body_schema):
            if cf.name not in seen:
              fields.append(cf)
              seen.add(cf.name)

      op_id = op.get("operationId") or f"{method}_{re.sub(r'[^a-zA-Z0-9]+', '_', path).strip('_')}"
      endpoints.append(
          CompiledEndpoint(
              endpoint_id=op_id,
              method=method.upper(),
              path=path,
              protocol="http",
              allow_unknown_fields=bool(op.get("x-wge-allow-unknown", False)),
              fields=fields,
          )
      )
  return endpoints


def parse_mcp_tools(doc: dict[str, Any]) -> list[CompiledEndpoint]:
  endpoints: list[CompiledEndpoint] = []
  tools = doc.get("tools", [])
  for tool in tools:
    if not isinstance(tool, dict) or "name" not in tool:
      continue
    tname = str(tool["name"])
    input_schema = tool.get("inputSchema", {}) if isinstance(tool.get("inputSchema"), dict) else {}
    fields = _compile_object_props(input_schema)
    endpoints.append(
        CompiledEndpoint(
            endpoint_id=f"mcp_{re.sub(r'[^a-zA-Z0-9]+', '_', tname)}",
            method="MCP_TOOL",
            path=f"tools/call:{tname}",
            protocol="mcp",
            allow_unknown_fields=bool(input_schema.get("additionalProperties", False)),
            fields=fields,
        )
    )
  return endpoints


def _cpp_escape(s: str) -> str:
  out: list[str] = []
  for ch in s:
    o = ord(ch)
    if ch == "\\":
      out.append("\\\\")
    elif ch == '"':
      out.append('\\"')
    elif ch == "\n":
      out.append("\\n")
    elif ch == "\r":
      out.append("\\r")
    elif ch == "\t":
      out.append("\\t")
    elif o < 0x20 or o == 0x7F:
      out.append(f"\\{o:03o}")
    else:
      out.append(ch)
  return "".join(out)


def _cpp_comment_safe(s: str) -> str:
  return re.sub(r"[\x00-\x1f\x7f]+", " ", s).replace("*/", "* /").strip()


def _seclang_safe_ident(s: str) -> str:
  return re.sub(r"[^A-Za-z0-9_.\-]", "", s)


def _seclang_safe_msg(s: str) -> str:
  cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", s)
  return cleaned.replace("\\", "\\\\").replace("'", "").replace('"', "").strip()


def _cpp_int64_expr(val: int) -> str:
  clamped = max(_INT64_MIN, min(_INT64_MAX, val))
  if clamped == _INT64_MIN:
    return "std::numeric_limits<int64_t>::min()"
  return f"{clamped}LL"


def _cpp_uint64_expr(val: int) -> str:
  clamped = max(0, min(_UINT64_MAX, val))
  if clamped == _UINT64_MAX:
    return "std::numeric_limits<uint64_t>::max()"
  return f"{clamped}ULL"


def emit_cpp(endpoints: list[CompiledEndpoint]) -> str:
  lines = [
      "// AUTO-GENERATED by WGE Schema Compiler (tools/schema_compiler/compile_contracts.py)",
      "// DO NOT EDIT MANUALLY — regenerate from OpenAPI 3.x / MCP tools/list JSON.",
      "#pragma once",
      "",
      "#include <cstdint>",
      "#include <limits>",
      "#include <string>",
      "#include <unordered_map>",
      '#include "common/field_contract.h"',
      "",
      "namespace Wge::Generated {",
      "",
      "inline std::unordered_map<std::string, Wge::Common::EndpointContract> buildEndpointContracts() {",
      "  using namespace Wge::Common;",
      "  std::unordered_map<std::string, EndpointContract> registry;",
      "",
  ]
  for ep in endpoints:
    var = f"ep_{re.sub(r'[^a-zA-Z0-9_]', '_', ep.endpoint_id)}"
    lines.append(
        f"  // [{_cpp_comment_safe(ep.protocol.upper())}] {_cpp_comment_safe(ep.method)} {_cpp_comment_safe(ep.path)}"
    )
    lines.append("  {")
    key = f"{ep.method} {ep.path}"
    lines.append(
        f'    EndpointContract {var}({"true" if ep.allow_unknown_fields else "false"}, "{_cpp_escape(key)}");'
    )
    for f in ep.fields:
      lines.append("    {")
      lines.append("      FieldContract fc;")
      lines.append(f'      fc.name = "{_cpp_escape(f.name)}";')
      lines.append(f"      fc.type = {f.cpp_field_type};")
      lines.append(f"      fc.required = {'true' if f.required else 'false'};")
      lines.append(f"      fc.min_len = {f.min_len};")
      lines.append(f"      fc.max_len = {f.max_len};")
      if f.cpp_field_type == "FieldType::UInt64":
        if f.min_int is not None and f.min_int >= 0:
          lines.append(f"      fc.min_uint = {_cpp_uint64_expr(f.min_int)};")
        if f.max_int is not None and f.max_int >= 0:
          lines.append(f"      fc.max_uint = {_cpp_uint64_expr(f.max_int)};")
      else:
        if f.min_int is not None:
          lines.append(f"      fc.min_int = {_cpp_int64_expr(f.min_int)};")
        if f.max_int is not None:
          lines.append(f"      fc.max_int = {_cpp_int64_expr(f.max_int)};")
      if f.enum_values:
        vals = ", ".join(f'"{_cpp_escape(v)}"' for v in sorted(f.enum_values))
        lines.append(f"      fc.enum_values = {{{vals}}};")
      lines.append(f"      {var}.addField(std::move(fc));")
      lines.append("    }")
    lines.append(f'    registry.emplace("{_cpp_escape(key)}", std::move({var}));')
    lines.append("  }")
    lines.append("")

  lines.append("  return registry;")
  lines.append("}")
  lines.append("} // namespace Wge::Generated")
  lines.append("")
  return "\n".join(lines)


def emit_seclang(endpoints: list[CompiledEndpoint], base_rule_id: int = 980000) -> str:
  lines = [
      "# AUTO-GENERATED by WGE Schema Compiler (Tier 0/2 Tri-Engine SecLang++ Ruleset)",
      "SecRuleEngine On",
      "",
  ]
  rid = base_rule_id
  for ep in endpoints:
    safe_path = _seclang_safe_msg(ep.path)
    lines.append(
        f"# Route: {_cpp_comment_safe(ep.method)} {_cpp_comment_safe(ep.path)} ({_cpp_comment_safe(ep.protocol)})"
    )
    if ep.protocol == "mcp":
      lines.append(
          f'SecRule REQUEST_BODY "@syntaxAst mcp:70" '
          f'"id:{rid},phase:2,deny,status:403,capture,t:none,'
          f"msg:'MCP structural poisoning/SSRF on {safe_path}'\""
      )
      rid += 1
      lines.append(
          f'SecRule REQUEST_BODY "@semanticScore ssrf:75" '
          f'"id:{rid},phase:2,deny,status:403,capture,t:autoDecode,'
          f"msg:'MCP tool argument SSRF on {safe_path}'\""
      )
      rid += 1
      continue

    for f in ep.fields:
      safe_fname = _seclang_safe_ident(f.name)
      if not safe_fname:
        continue
      if f.cpp_field_type == "FieldType::CodeOrPrompt":
        lines.append(
            f'SecRule ARGS:{safe_fname} "@syntaxAst mcp:75" '
            f'"id:{rid},phase:2,deny,status:403,capture,t:none,'
            f"msg:'Prompt/MCP injection on {safe_path} field {safe_fname}'\""
        )
        rid += 1
      elif f.cpp_field_type == "FieldType::FreeText":
        lines.append(
            f'SecRule ARGS:{safe_fname} "@syntaxAst xss:75" '
            f'"id:{rid},phase:2,deny,status:403,capture,t:autoDecode,'
            f"msg:'HTML5/JS XSS breakout on FreeText {safe_path}:{safe_fname}'\""
        )
        rid += 1
      elif f.cpp_field_type == "FieldType::Any":
        lines.append(
            f'SecRule ARGS:{safe_fname} "@syntaxAst any:75" '
            f'"id:{rid},phase:2,deny,status:403,capture,t:autoDecode,'
            f"msg:'Syntax AST breakout on {safe_path}:{safe_fname}'\""
        )
        rid += 1
    lines.append("")
  return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
  parser = argparse.ArgumentParser(
      description="Compile OpenAPI 3.x or MCP tools/list JSON into WGE FieldContract C++23 & SecLang++"
  )
  parser.add_argument("input", type=Path, help="Path to OpenAPI 3.x JSON or MCP tools/list JSON")
  parser.add_argument("--cpp-out", type=Path, help="Output path for generated C++23 header")
  parser.add_argument("--seclang-out", type=Path, help="Output path for generated SecLang++ rules")
  parser.add_argument("--base-id", type=int, default=980000, help="Base SecRule ID")
  args = parser.parse_args(argv)

  doc = json.loads(args.input.read_text(encoding="utf-8"))
  endpoints: list[CompiledEndpoint] = []
  if "paths" in doc:
    endpoints.extend(parse_openapi(doc))
  if "tools" in doc:
    endpoints.extend(parse_mcp_tools(doc))

  if not endpoints:
    print("No OpenAPI paths or MCP tools found in input JSON.", file=sys.stderr)
    return 1

  cpp_code = emit_cpp(endpoints)
  seclang_code = emit_seclang(endpoints, base_rule_id=args.base_id)

  if args.cpp_out:
    args.cpp_out.parent.mkdir(parents=True, exist_ok=True)
    args.cpp_out.write_text(cpp_code, encoding="utf-8")
  if args.seclang_out:
    args.seclang_out.parent.mkdir(parents=True, exist_ok=True)
    args.seclang_out.write_text(seclang_code, encoding="utf-8")
  if not args.cpp_out and not args.seclang_out:
    print(cpp_code)
    print(seclang_code)

  return 0


if __name__ == "__main__":
  raise SystemExit(main())
