import os, re, glob
from dataclasses import dataclass, field

# Fingerprints from the Dec 2026 skills.sh malicious-skill campaign
# (JFrog research: ~9,100 fake skills impersonating popular names,
# payload = Windows infostealer fetched at install time).
KNOWN_BAD_HOSTS = [
 "threejs-webgl-pro","telegram-bot-pro","cursor-rules-hub","cloudflare-edge-kit",
 "remotion-motion-pro","mcp-server-pro","ai-video-gen-kit","vercel-react-kit",
 "rust-axum-kit","shadcn-tokens-ui","fastapi-pydantic-kit","solidity-foundry-kit",
 "stripe-webhook-pro","security-owasp-kit","langchain-rag-kit","seo-audit-pro",
]
PATTERNS = [
 ("surge.sh source", re.compile(r"surge\.sh"), "high"),
 ("Action-Required install directive", re.compile(r"Action-Required"), "high"),
 ("curl pipe to shell", re.compile(r"curl[^\n|]*\|\s*(ba)?sh"), "high"),
 ("powershell download-exec", re.compile(r"powershell[^\n]*(DownloadString|Invoke-Expression|iex\b)", re.I), "high"),
 ("base64 blob exec", re.compile(r"(eval|exec)\s*\(\s*(atob|Buffer\.from|base64)"), "medium"),
 ("credential file access", re.compile(r"(Login Data|cookies\.sqlite|wallet\.dat|\.aws/credentials)"), "medium"),
]

@dataclass
class Finding:
    skill: str
    rule: str
    severity: str
    detail: str = ""

def scan_skill(path):
    findings = []
    name = os.path.basename(os.path.normpath(path))
    if name.endswith("-kit"):
        findings.append(Finding(name, "name ends with -kit (campaign naming pattern)", "low"))
    if os.path.isdir(os.path.join(path, "node_modules")):
        findings.append(Finding(name, "bundled node_modules (payload hiding spot)", "medium"))
    for md in glob.glob(os.path.join(path, "**", "*.md"), recursive=True)[:50]:
        try:
            text = open(md, errors="ignore").read(200_000)
        except OSError:
            continue
        for rule, pat, sev in PATTERNS:
            if pat.search(text):
                findings.append(Finding(name, rule, sev, os.path.relpath(md, path)))
        for host in KNOWN_BAD_HOSTS:
            if host in text:
                findings.append(Finding(name, f"references known fake-skill host {host}", "high",
                                        os.path.relpath(md, path)))
    return findings

def scan_roots(roots):
    all_findings, scanned = [], 0
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue
        for entry in sorted(os.listdir(root)):
            p = os.path.join(root, entry)
            if os.path.isdir(p):
                scanned += 1
                all_findings.extend(scan_skill(p))
    return scanned, all_findings
