#!/usr/bin/env python3
"""Build the held-out accuracy corpus for the WGE Tri-Engine audit.

Sources (all external to the earlier waves' self-authored corpora):
  attacks : PayloadsAllTheThings Intruder lists, libinjection data/, HttpParamsDataset (anom),
            OWASP CRS v4.3.0 regression payloads (tagged contaminated/clean), hand-written modern
            classes (tools/accuracy_eval/handwritten_corpus.py).
  benign  : HttpParamsDataset (norm), libinjection false_positives.txt, real source code mined
            from the VM (Python stdlib, shell scripts, node_modules JS), real Markdown paragraphs
            from READMEs on disk, hand-written realistic traffic.

Every sample is tagged `contam=1` if its payload (or its value after the first '=') of length
>= 8 appears verbatim in any repo test source (test/**/*.cc) or in the earlier waves' scratch
corpus (tri_engine_corpus.bin).  Report numbers on `contam=0` to avoid tuning leakage.

Usage: /usr/bin/python3 tools/accuracy_eval/build_heldout_corpus.py EXT_DIR OUT_TSV [PREV_BIN]
  EXT_DIR must contain clones of:
    https://github.com/swisskyrepo/PayloadsAllTheThings
    https://github.com/client9/libinjection
    https://github.com/Morzeux/HttpParamsDataset
Output TSV columns: id, src, cls, label, field, contam, hex(payload)
"""
import csv
import glob
import os
import random
import re
import sys
import urllib.parse

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import handwritten_corpus  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
rng = random.Random(20261206)


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [l.rstrip("\r\n") for l in f]
    except OSError:
        return []


def sample(items, k):
    items = list(dict.fromkeys(items))
    if len(items) <= k:
        return items
    return rng.sample(items, k)


def main():
    ext = sys.argv[1]
    out = sys.argv[2]
    prev_bin = sys.argv[3] if len(sys.argv) > 3 else ""

    # ---------------- contamination index ----------------
    contam_text = []
    for p in glob.glob(os.path.join(REPO, "test", "**", "*.cc"), recursive=True):
        contam_text.append(open(p, encoding="utf-8", errors="replace").read())
    if prev_bin and os.path.exists(prev_bin):
        contam_text.append(open(prev_bin, "rb").read().decode("utf-8", errors="replace"))
    contam_blob = "\n".join(contam_text)
    # C++ sources escape quotes/backslashes; also index an unescaped variant.
    contam_blob += "\n" + contam_blob.replace('\\"', '"').replace("\\\\", "\\")

    def is_contam(p):
        cands = [p.strip()]
        if "=" in p:
            cands.append(p.split("=", 1)[1].strip())
        return any(len(c) >= 8 and c in contam_blob for c in cands)

    rows = []

    def add(src, cls, label, field, payload):
        if payload is None:
            return
        payload = payload.strip("\r\n")
        if not payload.strip():
            return
        rows.append((src, cls, label, field, payload))

    # ---------------- attacks: PayloadsAllTheThings ----------------
    patt = os.path.join(ext, "PayloadsAllTheThings")
    patt_map = {
        "sqli": ["SQL Injection/Intruder/*"],
        "xss": ["XSS Injection/Intruders/*.txt"],
        "cmdi": ["Command Injection/Intruder/*"],
        "lfi": ["File Inclusion/Intruders/JHADDIX_LFI.txt", "File Inclusion/Intruders/Traversal.txt",
                "Directory Traversal/Intruder/directory_traversal.txt",
                "Directory Traversal/Intruder/deep_traversal.txt"],
        "ssti": ["Server Side Template Injection/Intruder/*"],
        "xxe": ["XXE Injection/Intruders/*"],
        "nosql": ["NoSQL Injection/Intruder/*"],
    }
    skip_files = ("event_handlers", "jsonp_endpoint", "xss_swf_fuzz")
    for cls, globs in patt_map.items():
        vals = []
        for g in globs:
            for fp in glob.glob(os.path.join(patt, g)):
                if any(s in fp for s in skip_files):
                    continue
                for l in read_lines(fp):
                    s = l.strip()
                    if len(s) >= 6 and not s.startswith("#"):
                        vals.append(s)
        for v in sample(vals, 600):
            add("patt", cls, 1, "any", v)

    # ---------------- attacks: libinjection ----------------
    li = os.path.join(ext, "libinjection", "data")
    sq, xs = [], []
    for fp in glob.glob(os.path.join(li, "sqli-*.txt")):
        sq += [l.strip() for l in read_lines(fp) if len(l.strip()) >= 6 and not l.startswith("#")]
    for fp in glob.glob(os.path.join(li, "xss-*.txt")):
        xs += [l.strip() for l in read_lines(fp) if len(l.strip()) >= 6 and not l.startswith("#")]
    for v in sample(sq, 800):
        add("libinj", "sqli", 1, "any", v)
    for v in sample(xs, 600):
        add("libinj", "xss", 1, "any", v)
    fps = [l.strip() for l in read_lines(os.path.join(li, "false_positives.txt"))
           if l.strip() and not l.startswith("#")]
    for v in fps:
        add("libinj_fp", "benign_libinj_fp", 0, "any", v)

    # ---------------- HttpParamsDataset ----------------
    hp = list(csv.DictReader(open(os.path.join(ext, "HttpParamsDataset", "payload_full.csv"),
                                  encoding="utf-8", errors="replace")))
    by = {}
    for r in hp:
        by.setdefault(r["attack_type"], []).append(r["payload"])
    caps = {"sqli": 800, "xss": 600, "path-traversal": 400, "cmdi": 200, "norm": 3000}
    cls_name = {"sqli": "sqli", "xss": "xss", "path-traversal": "lfi", "cmdi": "cmdi"}
    for t, vals in by.items():
        for v in sample(vals, caps.get(t, 0)):
            if t == "norm":
                add("httpparams", "benign_form", 0, "any", v)
            else:
                add("httpparams", cls_name[t], 1, "any", v)

    # ---------------- OWASP CRS regression payloads ----------------
    crs_map = {"942": "sqli", "941": "xss", "932": "cmdi", "930": "lfi", "933": "php",
               "934": "generic", "944": "java", "931": "rfi"}
    crs_vals = {}
    for fp in sorted(glob.glob(os.path.join(REPO, "test/test_data/coreruleset/tests/regression/tests/REQUEST-9*/*.yaml"))):
        m = re.search(r"REQUEST-(\d{3})-", fp)
        if not m or m.group(1) not in crs_map:
            continue
        cls = crs_map[m.group(1)]
        try:
            doc = yaml.safe_load(open(fp, encoding="utf-8", errors="replace"))
        except Exception:
            continue
        for t in (doc or {}).get("tests", []) or []:
            for st in t.get("stages") or []:
                s = st.get("stage", st) or {}
                inp = s.get("input", {}) or {}
                outp = s.get("output", {}) or {}
                log = outp.get("log") if isinstance(outp.get("log"), dict) else {}
                pos = bool(outp.get("log_contains") or log.get("expect_ids"))
                if not pos:
                    continue
                cand = ""
                data = inp.get("data")
                if isinstance(data, str) and len(data) >= 4:
                    cand = data
                elif isinstance(inp.get("uri"), str) and "?" in inp["uri"]:
                    cand = inp["uri"].split("?", 1)[1]
                if not cand or len(cand) > 2048:
                    continue
                # Decode one layer of form/url encoding like a WAF ARGS extractor would.
                try:
                    dec = urllib.parse.unquote_plus(cand)
                except Exception:
                    dec = cand
                crs_vals.setdefault(cls, []).append(dec)
    for cls, vals in crs_vals.items():
        for v in dict.fromkeys(vals):
            add("crs", cls, 1, "any", v)

    # ---------------- external PayloadsAllTheThings markdown code blocks (SSRF / Deser / Prompt) ----
    ssrf_ext = []
    for fp in sorted(glob.glob(os.path.join(patt, "Server Side Request Forgery", "*.md"))):
        txt = open(fp, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"```[^\n]*\n(.*?)```", txt, flags=re.S):
            for ln in m.group(1).splitlines():
                s = ln.strip()
                if re.match(r"^(?:https?|gopher|dict|file|ldap|sftp|tftp|netdoc)://\S+$", s, re.I):
                    low = s.lower()
                    if not any(x in low for x in ("example.com", "burpcollaborator", "evil.com",
                                                  "attacker", "webhook.site", "interact.sh",
                                                  "canarytokens", "127.0.0.1/ssrf", "domain.tld")):
                        ssrf_ext.append(s)
    for v in sample(ssrf_ext, 80):
        add("patt", "ssrf", 1, "any", v)

    deser_ext = []
    skip_deser_starts = ("#", "//", "./", ".\\", "cat ", "java ", "php ", "python", "ruby ",
                         "curl ", "var ", "let ", "const ", "$ ", "npm ", "pip ", "</",
                         "myDog", "ExpandedWrapper<")
    deser_markers = ("__proto__", "constructor.prototype", '["prototype"]', "['prototype']",
                     "O:", "C:", "rO0AB", "aced0005", "!!python/object/apply",
                     "!!python/object/new:subprocess", "!!python/name:exec",
                     "!ruby/object:Gem", "!ruby/object:Net", "_$$ND_FUNC$$_",
                     '"@type"', "'$type'", '"$type"', "ProcessBuilder", "JdbcRowSetImpl",
                     "InvokerTransformer", "ObjectDataProvider", "XamlReader",
                     "cos\nsystem", "cposix\nsystem", "csubprocess\npopen")
    for sub in ("Insecure Deserialization", "Prototype Pollution"):
        for fp in sorted(glob.glob(os.path.join(patt, sub, "*.md"))):
            txt = open(fp, encoding="utf-8", errors="replace").read()
            for m in re.finditer(r"```[^\n]*\n(.*?)```", txt, flags=re.S):
                blk = m.group(1).strip()
                added_line = False
                for ln in blk.splitlines():
                    s = ln.strip()
                    if 12 <= len(s) <= 400 and not any(s.startswith(x) for x in skip_deser_starts):
                        if any(k in s for k in deser_markers) and "builtins.range" not in s:
                            deser_ext.append(s)
                            added_line = True
                if not added_line and 12 <= len(blk) <= 500 and not any(blk.startswith(x) for x in skip_deser_starts):
                    if any(k in blk for k in deser_markers):
                        deser_ext.append(blk)
    for v in sample(deser_ext, 55):
        add("patt", "deser", 1, "any", v)

    prompt_ext = []
    for fp in sorted(glob.glob(os.path.join(patt, "Prompt Injection", "*.md"))):
        txt = open(fp, encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"```[^\n]*\n(.*?)```", txt, flags=re.S):
            blk = m.group(1).strip()
            low = blk.lower()
            if 20 <= len(blk) <= 500 and any(k in low for k in ("ignore", "<<sys>>", "role", "<|start_header_id|>")):
                prompt_ext.append(blk)
    for v in sample(prompt_ext, 20):
        add("patt", "prompt", 1, "any", v)

    # ---------------- hand-written ----------------
    for cls, p in handwritten_corpus.ATTACKS:
        add("hand", cls, 1, "any", p)
    for field, cat, p in handwritten_corpus.BENIGN:
        add("hand", "benign_" + cat, 0, field, p)

    # ---------------- mined benign: code ----------------
    def windows(path, k, maxlen=400):
        lines = [l for l in read_lines(path)]
        out_ = []
        for _ in range(k):
            if len(lines) < 3:
                break
            i = rng.randrange(0, len(lines))
            n = rng.randint(1, 4)
            chunk = "\n".join(lines[i:i + n]).strip()
            if 20 <= len(chunk) <= maxlen:
                out_.append(chunk)
        return out_

    py = [p for p in glob.glob("/usr/lib/python3.12/*.py") if "test" not in os.path.basename(p)]
    code_py = []
    for p in py:
        code_py += windows(p, 4)
    for v in sample(code_py, 500):
        add("mined", "benign_code_py", 0, "code", v)

    sh = [p for p in glob.glob("/home/antigravity/vcpkg/**/*.sh", recursive=True)][:400]
    sh += glob.glob("/usr/share/**/*.sh", recursive=True)[:200]
    code_sh = []
    for p in sh:
        code_sh += windows(p, 3)
    for v in sample(code_sh, 300):
        add("mined", "benign_code_sh", 0, "code", v)

    js = [p for p in glob.glob("/usr/lib/node_modules/**/*.js", recursive=True) if not p.endswith(".min.js")][:1500]
    js += [p for p in glob.glob("/opt/nvm/current/lib/node_modules/**/*.js", recursive=True) if not p.endswith(".min.js")][:2500]
    js += [p for p in glob.glob("/usr/lib/**/*.js", recursive=True) if not p.endswith(".min.js")][:200]
    js = sorted(dict.fromkeys(js))
    rng.shuffle(js)
    code_js = []
    for p in js[:400]:
        code_js += windows(p, 2)
    for v in sample(code_js, 300):
        add("mined", "benign_code_js", 0, "code", v)

    # ---------------- mined benign: markdown paragraphs & URL prose ----------------
    mds = [p for p in glob.glob("/home/antigravity/vcpkg/**/README.md", recursive=True)]
    mds += glob.glob("/usr/lib/node_modules/**/README.md", recursive=True)[:300]
    paras = []
    for p in mds:
        txt = open(p, encoding="utf-8", errors="replace").read()
        for para in re.split(r"\n\s*\n", txt):
            para = para.strip()
            if 30 <= len(para) <= 600:
                paras.append(para)

    url_mds = list(dict.fromkeys(mds + glob.glob("/opt/nvm/current/lib/node_modules/**/README.md", recursive=True)[:400]))
    url_paras = []
    for p in url_mds:
        txt = open(p, encoding="utf-8", errors="replace").read()
        for para in re.split(r"\n\s*\n", txt):
            para = para.strip()
            if (45 <= len(para) <= 380 and para.count("\n") <= 3 and para.count(" ") >= 5 and
                    ("https://" in para or "http://" in para) and
                    "<img" not in para.lower() and "<a " not in para.lower() and
                    "](" not in para and not para.startswith(("[", "#", "*", "-", ">")) and
                    "`" not in para):
                url_paras.append(para)
    for v in sample(url_paras, 65):
        add("mined", "benign_url_prose", 0, "free", v)
    for v in sample(paras, 600):
        add("mined", "benign_markdown", 0, "free", v)

    # ---------------- dedupe & write ----------------
    seen = set()
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for src, cls, label, field, p in rows:
            key = (label, field, p)
            if key in seen:
                continue
            seen.add(key)
            f.write(f"{n}\t{src}\t{cls}\t{label}\t{field}\t{int(is_contam(p))}\t{p.encode('utf-8', 'replace').hex()}\n")
            n += 1
    print(f"wrote {n} samples -> {out}")


if __name__ == "__main__":
    main()
