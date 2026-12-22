# skill-guard

Scan your agent-skill library for known malicious-skill campaign fingerprints
before an install-time payload runs on your machine.

In December 2026, researchers found ~9,100 fake skills on skills.sh
impersonating popular names. Installing one instructed the agent to run a
script that dropped a Windows infostealer (browser passwords, cookies, wallet
extensions). `skill-guard` checks the fingerprints of that campaign locally:
`surge.sh` sources, `Action-Required` install directives, known fake-skill
hosts, bundled `node_modules`, `curl | sh`, PowerShell download-exec, and
credential-file access patterns.

## Usage

```bash
python -m skill_guard.cli ~/.skills-manager/skills ~/workspace/skills
```

Exit code is non-zero when a finding at or above `--fail-on` severity exists,
so it drops into CI or a pre-install hook.

## Status

Early. Fingerprint list is versioned in `skill_guard/scanner.py`; PRs adding
new campaign indicators welcome.
