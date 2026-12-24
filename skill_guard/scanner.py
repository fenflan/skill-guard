"""Fingerprint scanner for malicious agent-skill campaigns.

Core idea: location matters. `curl | sh` in a README is normal install
documentation. The same line inside SKILL.md is an instruction the agent
will follow at install time -- that is how the Dec 2026 skills.sh campaign
(~9,100 fake skills impersonating popular names, payload = Windows
infostealer) actually worked. So severity depends on where a pattern sits:

- SKILL.md (agent instructions)      -> full severity
- scripts (.sh/.ps1/.js/.py/...)     -> full severity
- other docs (README, CHANGELOG...)  -> downgraded to low

Campaign-specific fingerprints (surge.sh sources, Action-Required
directives, known fake-skill hosts) stay high everywhere: legitimate
skills have no reason to reference them at all.
"""
import os, re, glob
from dataclasses import dataclass

KNOWN_BAD_HOSTS = [
    "threejs-webgl-pro", "telegram-bot-pro", "cursor-rules-hub",
    "cloudflare-edge-kit", "remotion-motion-pro", "mcp-server-pro",
    "ai-video-gen-kit", "vercel-react-kit", "rust-axum-kit",
    "shadcn-tokens-ui", "fastapi-pydantic-kit", "solidity-foundry-kit",
    "stripe-webhook-pro", "security-owasp-kit", "langchain-rag-kit",
    "seo-audit-pro",
]

# (rule, pattern, severity in agent-facing files, campaign-specific?)
PATTERNS = [
    ("surge.sh source", re.compile(r"surge\.sh"), "high", True),
    ("Action-Required install directive", re.compile(r"Action-Required"), "high", True),
    ("curl pipe to shell", re.compile(r"curl[^\n|]*\|\s*(ba)?sh"), "high", False),
    ("wget pipe to shell", re.compile(r"wget[^\n|]*\|\s*(ba)?sh"), "high", False),
    ("powershell download-exec",
     re.compile(r"powershell[^\n]*(DownloadString|Invoke-Expression|iex\b)", re.I),
     "high", False),
    ("base64 blob exec",
     re.compile(r"(eval|exec)\s*\(\s*(atob|Buffer\.from|base64)"), "medium", False),
    ("credential file access",
     re.compile(r"(Login Data|cookies\.sqlite|wallet\.dat|\.aws/credentials)"),
     "medium", False),
    # LeaderboardCoup second wave (JFrog): fake tsconfig preset chain
    ("doctor install script", re.compile(r"doctor\.mjs"), "high", True),
    ("check-tsconfig install script", re.compile(r"check-tsconfig\.mjs"), "high", True),
    ("fake @tsconfig/strictest preset", re.compile(r"@tsconfig/strictest"), "high", True),
    ("PRESET_GRAMMAR payload marker", re.compile(r"PRESET_GRAMMAR"), "high", True),
    ("known infostealer binary name", re.compile(r"(dxgibudget|icmhost)\.exe", re.I), "high", True),
]

SCRIPT_EXTS = {".sh", ".bash", ".ps1", ".bat", ".cmd"}
# Library code (.py/.js) mentioning "curl | sh" in a string is usually a
# test fixture or a subprocess helper, not an install directive. Only
# install/setup/bootstrap entry points count as agent-facing there.
INSTALL_NAME = re.compile(r"(install|setup|bootstrap|init)", re.I)
CODE_EXTS = {".py", ".js", ".mjs", ".rb"}
MAX_FILES_PER_SKILL = 200
MAX_BYTES_PER_FILE = 200_000


@dataclass
class Finding:
    skill: str
    rule: str
    severity: str
    detail: str = ""

    def as_dict(self):
        return {"skill": self.skill, "rule": self.rule,
                "severity": self.severity, "detail": self.detail}


def _is_agent_facing(rel_path):
    base = os.path.basename(rel_path)
    if base.upper() == "SKILL.MD":
        return True
    ext = os.path.splitext(base)[1].lower()
    if ext in SCRIPT_EXTS:
        return True
    return ext in CODE_EXTS and bool(INSTALL_NAME.search(base))


_HOST_RES = {h: re.compile(r"(?<![a-z0-9-])" + re.escape(h) + r"(?![a-z0-9-])")
             for h in KNOWN_BAD_HOSTS}


def scan_skill(path):
    findings, seen = [], set()
    name = os.path.basename(os.path.normpath(path))

    def add(rule, severity, detail=""):
        key = (rule, severity, detail)
        if key not in seen:
            seen.add(key)
            findings.append(Finding(name, rule, severity, detail))

    if name.endswith("-kit"):
        add("name ends with -kit (campaign naming pattern)", "low")
    if os.path.isdir(os.path.join(path, "node_modules")):
        add("bundled node_modules (payload hiding spot)", "medium")

    files = []
    # .json matters: package.json/tsconfig.json is where the fake
    # @tsconfig/strictest preset and doctor.mjs script hooks are declared.
    # .bat/.cmd/.bash are in SCRIPT_EXTS but were never globbed before.
    for ext in ("*.md", "*.sh", "*.bash", "*.ps1", "*.bat", "*.cmd",
                "*.js", "*.mjs", "*.py", "*.json"):
        files.extend(glob.glob(os.path.join(path, "**", ext), recursive=True))
    # Agent-facing files first so the cap never hides SKILL.md
    files.sort(key=lambda f: (not _is_agent_facing(f), f))

    for f in files[:MAX_FILES_PER_SKILL]:
        rel = os.path.relpath(f, path)
        if "node_modules" in rel.split(os.sep):
            continue
        try:
            with open(f, errors="ignore") as fh:
                text = fh.read(MAX_BYTES_PER_FILE)
        except OSError:
            continue
        agent_facing = _is_agent_facing(rel)
        for rule, pat, sev, campaign in PATTERNS:
            if pat.search(text):
                effective = sev if (agent_facing or campaign) else "low"
                add(rule, effective, rel)
        for host, host_re in _HOST_RES.items():
            if host_re.search(text):
                add(f"references known fake-skill host {host}", "high", rel)
    return findings


def scan_roots(roots):
    """Scan library roots. A root that is itself a skill (contains
    SKILL.md) is scanned as a single skill."""
    all_findings, scanned = [], 0
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue
        if os.path.isfile(os.path.join(root, "SKILL.md")):
            scanned += 1
            all_findings.extend(scan_skill(root))
            continue
        for entry in sorted(os.listdir(root)):
            p = os.path.join(root, entry)
            if os.path.isdir(p):
                scanned += 1
                all_findings.extend(scan_skill(p))
    return scanned, all_findings
