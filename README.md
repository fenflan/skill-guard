# skill-guard

Scan your agent-skill library for malicious-skill campaign fingerprints
before an install-time payload runs on your machine.

In December 2026, researchers found ~9,100 fake skills on skills.sh
impersonating popular names (install counts inflated to ~100M). Installing
one instructed the agent to run a script that dropped a Windows
infostealer (browser passwords, cookies, wallet extensions).

## IOC feed

Known-campaign indicators live in [`iocs/`](iocs/) as machine-readable JSON — fake hosts, payload markers, infostealer names. Generic scanners judge whether a skill *looks* malicious; this feed is ground truth for what *is* malicious, updated as campaigns are reported. Complements NVIDIA SkillSpector / Snyk Agent Scan, does not replace them.

## The idea: location matters

`curl | sh` in a README is normal install documentation. The same line
inside `SKILL.md` is an instruction your agent will follow at install
time — that is how the campaign actually worked. skill-guard grades by
where a pattern sits:

| Where | Severity |
|---|---|
| `SKILL.md`, install/setup scripts | full (high) |
| library code, tests | low |
| README / CHANGELOG / docs | low |
| campaign fingerprints (`surge.sh` sources, `Action-Required` directives, known fake-skill hosts) | high everywhere — legitimate skills never reference them |

So a scan separates three questions: *is this from the malicious
campaign* (campaign fingerprints), *will my agent execute remote code
installing this* (high), and *does it merely mention such commands in
docs* (low).

## Usage

```bash
pip install fenflan-skill-guard   # or run from source: python -m skill_guard.cli
skill-guard ~/.skills-manager/skills ~/workspace/skills
skill-guard --json --min-severity medium path/to/skills
```

Exit code is non-zero when a finding at or above `--fail-on` severity
(default `high`) exists, so it drops into CI or a pre-install hook.
A root that is itself a skill (contains `SKILL.md`) is scanned as one skill.
Filenames, extensions, and campaign fingerprints match case-insensitively
(`INSTALL.BAT`, `setup.PS1`, `SURGE.SH`, `Doctor.MJS` — DNS and the
Windows filesystem ignore case), shell/Node/config/text variants
(`.zsh`, `.fish`, `.psm1`, `.cjs`, `.ts`, `.yaml`, `.toml`, `.txt`) are
scanned rather than read as clean, UTF-16 PowerShell scripts are decoded,
invisible-Unicode hiding spots are reported with line:col (tag-character
and variation-selector payload encoding, bidi overrides, zero-width
runs — while emoji ZWJ sequences, subdivision flags, Persian ZWNJ, and
RTL marks/isolates stay clean), and a scan root
that does not exist exits `2` instead of reporting "clean" — a typo'd
path in CI must fail, not pass.

## Example

Scanning a real library of 156 skills:

```
scanned 156 skills, 69 findings (high 18, medium 1, low 50)
[HIGH] codebase-memory-mcp: curl pipe to shell (SKILL.md)
[HIGH] browserskill: curl pipe to shell (install.sh)
[MEDIUM] guizang-social-card-skill: bundled node_modules (payload hiding spot) (node_modules)
```

No campaign fingerprints; the 18 highs are legitimate installers that
fetch remote code — exactly the ones worth eyeballing before install.

## 中文

扫描你的 agent 技能库，识别恶意 skill 活动的指纹（surge.sh 来源、
Action-Required 安装指令、已知假 skill 站名、包内藏 node_modules），
并按「出现位置」分级：写进 SKILL.md 让 agent 执行的远程代码是高危，
README 里的安装说明只是低危提示。装技能前跑一遍，或挂进 CI。

## Status

Early (v0.4.1). Fingerprint list is versioned in `skill_guard/scanner.py`;
PRs adding new campaign indicators welcome. MIT licensed.
