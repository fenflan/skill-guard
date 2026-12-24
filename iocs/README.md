# Malicious agent-skill IOC feed

Machine-readable indicators of compromise for known malicious agent-skill
campaigns. Generic scanners (NVIDIA SkillSpector, Snyk Agent Scan, Socket)
judge whether a skill *looks* malicious; this feed records what is *known*
malicious — fake hosts, payload markers, infostealer binary names — so any
tool can check a skill against ground truth in milliseconds, offline.

One JSON file per campaign. Fields: `campaign`, `reported_by`, `reported`,
`summary`, `indicators` (grouped), `audit_gap`, `sources`.

`skill-guard` (this repo) is the reference checker: zero-dependency,
location-aware severity (a `curl | sh` in README is documentation; the same
line in SKILL.md is an install-time instruction the agent will follow).

Contributions welcome: new campaign IOCs with a public source link.
Before submitting, validate the feed and its sync with the reference
checker (schema, https sources, no duplicates, every literal indicator
actually flaggable by the checker):

```bash
python -m skill_guard.ioc_check iocs/
```
