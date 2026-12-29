#!/usr/bin/env python3
"""Fail if the sha256 hashes in index.html's CSP no longer match its inline scripts.

The site ships a Content-Security-Policy meta tag whose script-src lists a sha256
hash per inline <script>. If a script is edited and the hash is not updated, the
browser refuses to run that script and nothing else complains. Run this after any
change to index.html:

    python3 tools/csp-check.py        # exit 0 = hashes match, 1 = they do not
"""
import base64, hashlib, pathlib, re, sys

HERE = pathlib.Path(__file__).resolve().parent
HTML = HERE / "index.html" if (HERE / "index.html").exists() else HERE.parent / "index.html"

def main() -> int:
    src = HTML.read_text(encoding="utf-8")
    meta = (re.search(r'<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]*content="([^"]*)"', src, re.I)
            or re.search(r"<meta[^>]+http-equiv=['\"]Content-Security-Policy['\"][^>]*content='([^']*)'", src, re.I))
    if not meta:
        print("FAIL: no Content-Security-Policy meta tag in index.html")
        return 1
    policy = meta.group(1)
    declared = set(re.findall(r"'sha256-([A-Za-z0-9+/=]{40,50})'", policy))
    body = re.sub(r"<!--.*?-->", "", src, flags=re.S)
    inline = []
    for m in re.finditer(r"<script(?![^>]*\bsrc=)([^>]*)>(.*?)</script>", body, re.S | re.I):
        attrs, code = m.group(1), m.group(2)
        if re.search(r'type=["\'](application/ld\+json|application/json)', attrs, re.I):
            continue
        inline.append(code)
    computed = {base64.b64encode(hashlib.sha256(c.encode("utf-8")).digest()).decode() for c in inline}
    missing = computed - declared
    stale = declared - computed
    print(f"inline scripts: {len(inline)} | hashes in policy: {len(declared)}")
    for h in sorted(missing):
        print("MISSING from policy:", h)
    for h in sorted(stale):
        print("STALE in policy (no matching script):", h)
    if missing or stale:
        print("FAIL: update the script-src hashes in index.html")
        return 1
    print("OK: every inline script matches a hash in the policy")
    return 0

if __name__ == "__main__":
    sys.exit(main())
