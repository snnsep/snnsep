import json, os, re, urllib.parse, urllib.request

USER = "snnsep"
# Các repo cần theo dõi: thêm một dòng "chủ/repo" (chỉ thêm khi advisory đã công bố)
REPOS = [
    "freescout-help-desk/freescout",
]
COLORS = {"critical": "8B0000", "high": "D93F0B", "medium": "E3A008", "low": "2EA44F"}


def fetch(repo):
    """Lấy mọi advisory đã công bố của repo (đi hết các trang)."""
    url = f"https://api.github.com/repos/{repo}/security-advisories?state=published&per_page=100"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "advisory-table"}
    if os.getenv("GH_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GH_TOKEN']}"
    while url:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers)) as res:
            yield from json.load(res)
            nxt = re.search(r'<([^>]+)>; rel="next"', res.headers.get("Link", ""))
            url = nxt.group(1) if nxt else None


def badge(label, color):
    return f"https://img.shields.io/badge/{urllib.parse.quote(label)}-{color}?style=flat-square"


rows = []
for repo in REPOS:
    for a in fetch(repo):
        # chỉ giữ advisory có credit cho mình
        if not any((c.get("login") or "").lower() == USER for c in a.get("credits") or []):
            continue
        sev = a.get("severity") or "unknown"
        score = (a.get("cvss") or {}).get("score")
        label = f"{sev.upper()} {score}" if score else sev.upper()
        cwe = (a.get("cwes") or [{}])[0]
        vuln = f"{cwe.get('name', 'Security issue')} `{cwe.get('cwe_id', '')}`".replace("|", "/")
        cve = f"<br/><sub>{a['cve_id']}</sub>" if a.get("cve_id") else ""
        rows.append((a.get("published_at") or "", (
            f"| ![{label}]({badge(label, COLORS.get(sev, '6E7781'))}) "
            f"| **[{repo.split('/')[1]}]({a['html_url']})**<br/><sub>{a['ghsa_id']}</sub>{cve} "
            f"| {vuln} | {(a.get('published_at') or '')[:10]} |"
        )))

# không tìm thấy gì thì dừng, giữ nguyên bảng cũ
if not rows:
    raise SystemExit("Khong tim thay advisory nao")

rows.sort(reverse=True)  # mới nhất lên đầu
block = "\n".join([
    "<!-- ADV:START -->",
    '<div align="center">',
    "",
    f"![published]({badge(f'published advisories: {len(rows)}', '4C8DFF')})",
    "",
    "| Severity | Project | Vulnerability | Published |",
    "|:---:|:---|:---|:---:|",
    *[r for _, r in rows],
    "",
    "</div>",
    "<!-- ADV:END -->",
])
text = open("README.md", encoding="utf-8").read()
text, n = re.subn(r"<!-- ADV:START -->.*?<!-- ADV:END -->", lambda m: block, text, flags=re.S)
assert n == 1, "Thieu dau ADV trong README"
open("README.md", "w", encoding="utf-8").write(text)
