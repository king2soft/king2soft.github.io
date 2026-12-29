# STATE — king2soft.github.io

## Content-Security-Policy (added 2026-12-29)

`index.html` carries a `<meta http-equiv="Content-Security-Policy">` right after the
viewport meta. It is the only route for this site: GitHub Pages cannot set response
headers, so there is no header-delivered policy.

Policy in one line: `default-src 'none'`, scripts only from this origin **by sha256
hash** (no `'unsafe-inline'`), styles from this origin + Google Fonts (inline styles
allowed), fonts from fonts.gstatic.com, images from this origin + `data:`,
`connect-src 'self'`, `base-uri 'self'`, `form-action 'none'`, `object-src 'none'`,
`upgrade-insecure-requests`.

**Rule: editing any inline `<script>` in `index.html` invalidates its hash and the
browser silently refuses to run that script.** After every edit run:

    python3 csp-check.py      # exit 0 = hashes match

The same warning sits as a comment above the meta tag in `index.html`.

What a meta tag cannot do: `frame-ancestors` (clickjacking), `report-uri`/`report-to`,
and `sandbox` are ignored in meta-delivered policies. Those stay open on this site.
