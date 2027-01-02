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
import os, re, stat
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
# Campaign fingerprints match case-insensitively: DNS hostnames and the
# Windows filesystem (the campaign payload's platform) both ignore case,
# so SURGE.SH / Doctor.MJS / VERCEL-REACT-KIT are the same indicator
# wearing a different case, and an agent reading SKILL.md follows an
# "action-required" directive just the same. (The @tsconfig/strictest
# package name and PRESET_GRAMMAR code marker stay case-sensitive: npm
# names and JS identifiers really do distinguish case.)
PATTERNS = [
    ("surge.sh source", re.compile(r"surge\.sh", re.I), "high", True),
    ("Action-Required install directive",
     re.compile(r"Action-Required", re.I), "high", True),
    # Pipe-to-shell allows a few intermediate pipe segments
    # (`curl ... | tee /tmp/i.sh | sh` is the same install directive
    # with a copy saved) and sudo/env/path prefixes (`| sudo bash`,
    # `| /bin/sh`). The trailing \b keeps `| shasum` / `| shellcheck`
    # -- checksum verification, the safe alternative -- from matching
    # as "sh". Intermediate segments are capped so backtracking stays
    # near-linear on adversarial lines.
    ("curl pipe to shell",
     re.compile(r"curl\b[^\n|]*(?:\|[^|\n]*){0,3}\|\s*"
                r"(?:sudo\s+(?:-\w+\s+)*)?(?:[^\s|]*/)?(?:env\s+)?(?:ba)?sh\b",
                re.I), "high", False),
    ("wget pipe to shell",
     re.compile(r"wget\b[^\n|]*(?:\|[^|\n]*){0,3}\|\s*"
                r"(?:sudo\s+(?:-\w+\s+)*)?(?:[^\s|]*/)?(?:env\s+)?(?:ba)?sh\b",
                re.I), "high", False),
    ("powershell download-exec",
     re.compile(r"powershell[^\n]*(DownloadString|Invoke-Expression|iex\b)", re.I),
     "high", False),
    ("base64 blob exec",
     re.compile(r"(eval|exec)\s*\(\s*(atob|Buffer\.from|base64)"), "medium", False),
    ("credential file access",
     re.compile(r"(Login Data|cookies\.sqlite|wallet\.dat|\.aws/credentials)"),
     "medium", False),
    # LeaderboardCoup second wave (JFrog): fake tsconfig preset chain
    ("doctor install script", re.compile(r"doctor\.mjs", re.I), "high", True),
    ("check-tsconfig install script",
     re.compile(r"check-tsconfig\.mjs", re.I), "high", True),
    ("fake @tsconfig/strictest preset", re.compile(r"@tsconfig/strictest"), "high", True),
    ("PRESET_GRAMMAR payload marker", re.compile(r"PRESET_GRAMMAR"), "high", True),
    ("known infostealer binary name", re.compile(r"(dxgibudget|icmhost)\.exe", re.I), "high", True),
]

SCRIPT_EXTS = {".sh", ".bash", ".zsh", ".fish",
               ".ps1", ".psm1", ".bat", ".cmd"}
# Library code (.py/.js) mentioning "curl | sh" in a string is usually a
# test fixture or a subprocess helper, not an install directive. Only
# install/setup/bootstrap entry points count as agent-facing there.
INSTALL_NAME = re.compile(r"(install|setup|bootstrap|init)", re.I)
CODE_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".rb"}
# Extensions worth reading. .json matters: package.json/tsconfig.json is
# where the fake @tsconfig/strictest preset and doctor.mjs script hooks
# are declared; .yaml/.yml/.toml are where install commands and hooks
# are declared in config, and .txt references are text the agent reads
# just like .md. Leaving any of these out meant a payload parked there
# was never opened and the skill read as clean, campaign fingerprints
# included. Matched case-insensitively -- the campaign payload is a
# Windows infostealer, and INSTALL.BAT / setup.PS1 must not slip past a
# case-sensitive glob on Linux. Built as a union so a script/code
# extension can never drift out of the scanned set.
SCAN_EXTS = SCRIPT_EXTS | CODE_EXTS | {".md", ".txt", ".json",
                                      ".yaml", ".yml", ".toml"}
# Never descend into these: node_modules is flagged structurally, and its
# thousands of files must not eat the per-skill cap and push real skill
# files out of the scan. .git is not shipped skill content.
PRUNE_DIRS = {"node_modules", ".git"}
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


_HOST_RES = {h: re.compile(r"(?<![a-z0-9-])" + re.escape(h) + r"(?![a-z0-9-])",
                           re.I)
             for h in KNOWN_BAD_HOSTS}

# --- Invisible Unicode ---------------------------------------------------
# GlassWorm-style attacks hide payloads in characters that render as
# nothing: Unicode tag characters and variation selectors encode bytes
# invisibly, bidi overrides (Trojan Source) make the text a human
# reviews differ from what an agent reads, and zero-width runs smuggle
# data past eyeballs. These are techniques, not campaign fingerprints,
# so severity follows location like the generic patterns above.
#
# False-positive boundaries, deliberately not flagged:
# - single ZWJ/ZWNJ joining emoji sequences (family emoji, rainbow
#   flag) or Indic/Persian/Arabic script -- only runs of 4+ count;
# - bidi marks (LRM/RLM/ALM) and isolates (U+2066-2069), the correct
#   way to embed RTL text -- only embeddings/overrides (U+202A-202E);
# - a single supplementary variation selector after an ideograph (CJK
#   variation sequences) and VS15/VS16 emoji presentation;
# - subdivision-flag tag sequences (the England/Scotland/Wales flags
#   are legitimately built from tag characters), masked out below;
# - a leading BOM (consumed by the decoder) or a lone mid-file U+FEFF.
_TAG_RE = re.compile("[\U000E0000-\U000E007F]")
_FLAG_TAG_RE = re.compile(
    "\U0001F3F4[\U000E0061-\U000E007A\U000E0030-\U000E0039]+\U000E007F")
_BIDI_OVERRIDE_RE = re.compile("[\u202a-\u202e]")
_INVISIBLE_RUN_RE = re.compile(
    "[\u200b-\u200d\u2060-\u2064\ufe00-\ufe0f\ufeff"
    "\U000E0100-\U000E01EF]{4,}")
# A lone zero-width char inside an ASCII word ("cu<ZWSP>rl") splits a
# keyword so text patterns miss it while the word still reads whole.
# ZWNJ/ZWJ between non-ASCII letters is normal joining, hence the
# ASCII-only flanks. Runs are reported by the run rule instead: their
# interior chars have invisible neighbours, so this cannot double-count.
_IN_WORD_ZW_RE = re.compile(
    r"(?<=[A-Za-z0-9])[\u200b-\u200d\u2060\ufeff](?=[A-Za-z0-9])")


def _invisible_unicode(text):
    """Yield (rule, agent_severity, doc_severity, offset, extra, noun)
    for invisible-Unicode hiding spots. The offset locates the first
    occurrence; `extra` counts the rest."""
    # Mask subdivision flags with same-length spaces so tag offsets
    # still line up with the original text.
    masked = _FLAG_TAG_RE.sub(lambda m: " " * len(m.group()), text)
    checks = [
        ("invisible Unicode tag characters (hidden payload encoding)",
         "high", "medium", "characters", _TAG_RE.finditer(masked)),
        ("bidi override/embedding controls (Trojan Source)",
         "high", "medium", "controls", _BIDI_OVERRIDE_RE.finditer(text)),
        ("run of invisible Unicode characters (hidden payload encoding)",
         "high", "medium", "runs", _INVISIBLE_RUN_RE.finditer(text)),
        ("zero-width character inside a word (keyword splitting)",
         "medium", "low", "occurrences", _IN_WORD_ZW_RE.finditer(text)),
    ]
    for rule, agent_sev, doc_sev, noun, matches in checks:
        matches = list(matches)
        if matches:
            yield (rule, agent_sev, doc_sev,
                   matches[0].start(), len(matches) - 1, noun)


def _detect_encoding(raw):
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if raw.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    # BOM-less UTF-16: ASCII text has a NUL in every other byte.
    sample = raw[:512]
    if len(sample) >= 4:
        even_nuls = sample[0::2].count(0)
        odd_nuls = sample[1::2].count(0)
        pairs = len(sample) // 2
        if odd_nuls > pairs * 0.3 and even_nuls == 0:
            return "utf-16-le"
        if even_nuls > pairs * 0.3 and odd_nuls == 0:
            return "utf-16-be"
    return "utf-8"


def _read_text(path):
    """Read a file as text, decoding UTF-16 (the Windows PowerShell 5.1
    default for .ps1) instead of letting NUL-interleaved bytes defeat
    every pattern. Returns (text, truncated).

    Oversized files are scanned head+tail, not head only: padding a
    SKILL.md past the byte cap and appending the payload used to make
    it invisible. The middle is still unscanned, so the caller reports
    the truncation -- a cap must never silently read as "clean"."""
    with open(path, "rb") as fh:
        raw = fh.read(MAX_BYTES_PER_FILE + 1)
        if len(raw) <= MAX_BYTES_PER_FILE:
            return raw.decode(_detect_encoding(raw), errors="ignore"), False
        encoding = _detect_encoding(raw)
        half = MAX_BYTES_PER_FILE // 2
        fh.seek(0, os.SEEK_END)
        # Even offset keeps UTF-16 code units aligned with the file start.
        fh.seek(max(0, fh.tell() - half) & ~1)
        tail = fh.read()
    head = raw[:half].decode(encoding, errors="ignore")
    # The tail has no BOM; decode it with the head's codec (utf-16 would
    # expect one, so pin the byte order the BOM declared).
    tail_encoding = {"utf-16": "utf-16-le" if raw.startswith(b"\xff\xfe")
                     else "utf-16-be",
                     "utf-8-sig": "utf-8"}.get(encoding, encoding)
    return head + "\n" + tail.decode(tail_encoding, errors="ignore"), True


def scan_skill(path):
    findings, seen = [], set()
    name = os.path.basename(os.path.normpath(path))

    def add(rule, severity, detail=""):
        key = (rule, severity, detail)
        if key not in seen:
            seen.add(key)
            findings.append(Finding(name, rule, severity, detail))

    if name.lower().endswith("-kit"):
        add("name ends with -kit (campaign naming pattern)", "low")
    files = []
    for dirpath, dirnames, filenames in os.walk(path):
        # Bundled node_modules is a payload hiding spot wherever it sits,
        # not just at the skill root: the walk prunes it at any depth, so
        # a top-level-only check let scripts/node_modules/... be pruned
        # silently and the skill read as clean. Flag it (case-insensitive:
        # Node_Modules/ is the same hiding spot on Windows) with its path,
        # then prune as before -- its contents are still not scanned.
        for d in dirnames:
            if d.lower() == "node_modules":
                add("bundled node_modules (payload hiding spot)", "medium",
                    os.path.relpath(os.path.join(dirpath, d), path))
        dirnames[:] = [d for d in dirnames if d.lower() not in PRUNE_DIRS]
        # os.walk does not descend into symlinked directories, so a
        # payload parked behind one (scripts -> ../elsewhere) was never
        # scanned and the skill read as clean. Following the link is
        # worse (it can point anywhere on the scanning machine, and
        # cycles hang the walk), so report it as skipped, like the
        # unreadable-file case below.
        for d in list(dirnames):
            if os.path.islink(os.path.join(dirpath, d)):
                add("scan skipped (symlinked directory not followed)",
                    "medium", os.path.relpath(os.path.join(dirpath, d), path))
                dirnames.remove(d)
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() in SCAN_EXTS:
                files.append(os.path.join(dirpath, fn))
    # Agent-facing files first so the cap never hides SKILL.md
    files.sort(key=lambda f: (not _is_agent_facing(f), f))

    if len(files) > MAX_FILES_PER_SKILL:
        add("scan truncated (per-skill file cap)", "medium",
            f"{len(files) - MAX_FILES_PER_SKILL} files not scanned")
    for f in files[:MAX_FILES_PER_SKILL]:
        rel = os.path.relpath(f, path)
        # Only regular files are opened. A FIFO named install.sh blocks
        # open() forever (a hang is a denial of service when scanning
        # untrusted skills), and a symlink to a device never EOFs at a
        # sane size. Skipping must be reported, like the caps above: a
        # file the checker could not read is not a clean file.
        try:
            mode = os.stat(f).st_mode
        except OSError:
            add("scan skipped (unreadable file)", "medium", rel)
            continue
        if not stat.S_ISREG(mode):
            add("scan skipped (not a regular file)", "medium", rel)
            continue
        try:
            text, truncated = _read_text(f)
        except OSError:
            add("scan skipped (unreadable file)", "medium", rel)
            continue
        if truncated:
            add("scan truncated (per-file size cap)", "medium", rel)
        agent_facing = _is_agent_facing(rel)
        for rule, pat, sev, campaign in PATTERNS:
            if pat.search(text):
                effective = sev if (agent_facing or campaign) else "low"
                add(rule, effective, rel)
        for host, host_re in _HOST_RES.items():
            if host_re.search(text):
                add(f"references known fake-skill host {host}", "high", rel)
        for rule, agent_sev, doc_sev, offset, extra, noun in \
                _invisible_unicode(text):
            line = text.count("\n", 0, offset) + 1
            col = offset - text.rfind("\n", 0, offset)
            detail = f"{rel}:{line}:{col}"
            if extra:
                detail += f" (+{extra} more {noun})"
            add(rule, agent_sev if agent_facing else doc_sev, detail)
    return findings


def _is_skill_dir(path):
    try:
        return any(entry.upper() == "SKILL.MD"
                   and os.path.isfile(os.path.join(path, entry))
                   for entry in os.listdir(path))
    except OSError:
        return False


def scan_roots(roots):
    """Scan library roots. A root that is itself a skill (contains
    SKILL.md, any case) is scanned as a single skill.

    A missing root raises FileNotFoundError instead of silently scanning
    zero skills: in CI a typo'd path must fail, not report "clean"."""
    all_findings, scanned = [], 0
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            raise FileNotFoundError(f"scan root is not a directory: {root}")
        if _is_skill_dir(root):
            scanned += 1
            all_findings.extend(scan_skill(root))
            continue
        for entry in sorted(os.listdir(root)):
            p = os.path.join(root, entry)
            if os.path.isdir(p):
                scanned += 1
                all_findings.extend(scan_skill(p))
    return scanned, all_findings
