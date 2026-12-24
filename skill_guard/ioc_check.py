"""Validate the IOC feed and keep it in sync with the reference checker.

The feed in ``iocs/`` is the product; the scanner is only a reference
checker for it. Two failure modes this guards against:

1. A contributed IOC file that is malformed (missing fields, no public
   source, duplicate indicators) -- downstream tools parse these files.
2. Drift: an indicator lands in the JSON but the reference checker never
   learns to flag it (this happened with ``scripts/doctor.mjs``), so the
   checker silently under-reports a known campaign.

Zero-dependency, like the rest of the package. Run before submitting an
IOC contribution:

    python -m skill_guard.ioc_check iocs/
"""
import json
import os
import re
import sys
from datetime import date

from .scanner import KNOWN_BAD_HOSTS, PATTERNS

REQUIRED_FIELDS = ("campaign", "reported_by", "reported", "summary",
                   "indicators", "sources")

# Indicator groups whose entries are literal strings the reference checker
# must be able to flag. ``structural`` / ``repo_name_pattern`` are
# descriptive, not literals, so they are exempt.
LITERAL_GROUPS = ("hosts", "skill_md_markers", "script_markers",
                  "fake_packages", "payload_markers", "infostealer_binaries")


def _checker_covers(indicator):
    """True if some scanner pattern matches the indicator (or its basename
    for path-like markers such as ``scripts/doctor.mjs``)."""
    candidates = {indicator, os.path.basename(indicator)}
    return any(pat.search(c) for _, pat, _, _ in PATTERNS for c in candidates)


def validate_ioc(data, filename="<memory>"):
    """Return a list of error strings for one parsed IOC document."""
    errors = []
    if not isinstance(data, dict):
        return [f"{filename}: top level must be a JSON object"]
    for field in REQUIRED_FIELDS:
        if field not in data:
            errors.append(f"{filename}: missing required field {field!r}")
    for field in ("campaign", "reported_by", "summary"):
        if field in data and not (isinstance(data[field], str)
                                  and data[field].strip()):
            errors.append(f"{filename}: {field!r} must be a non-empty string")
    if "reported" in data:
        try:
            date.fromisoformat(data["reported"])
        except (TypeError, ValueError):
            errors.append(f"{filename}: 'reported' must be an ISO date "
                          f"(YYYY-MM-DD), got {data['reported']!r}")
    sources = data.get("sources")
    if sources is not None:
        if not (isinstance(sources, list) and sources):
            errors.append(f"{filename}: 'sources' must be a non-empty list "
                          "of public source URLs")
        else:
            for src in sources:
                if not (isinstance(src, str) and src.startswith("https://")):
                    errors.append(f"{filename}: source must be an https URL, "
                                  f"got {src!r}")
    indicators = data.get("indicators")
    if indicators is not None:
        if not isinstance(indicators, dict) or not indicators:
            errors.append(f"{filename}: 'indicators' must be a non-empty object")
        else:
            errors.extend(_validate_indicators(indicators, filename))
    return errors


def _validate_indicators(indicators, filename):
    errors = []
    for group, values in indicators.items():
        if isinstance(values, str):
            continue  # descriptive groups, e.g. repo_name_pattern
        if not isinstance(values, list) or not values:
            errors.append(f"{filename}: indicators.{group} must be a "
                          "non-empty list or a descriptive string")
            continue
        if not all(isinstance(v, str) and v.strip() for v in values):
            errors.append(f"{filename}: indicators.{group} entries must be "
                          "non-empty strings")
            continue
        if len(set(values)) != len(values):
            errors.append(f"{filename}: indicators.{group} has duplicates")
    # Sync with the reference checker.
    for host in indicators.get("fake_skill_hosts", []):
        if host not in KNOWN_BAD_HOSTS:
            errors.append(f"{filename}: fake_skill_hosts entry {host!r} is "
                          "not in scanner.KNOWN_BAD_HOSTS (checker drift)")
    for group in LITERAL_GROUPS:
        for indicator in indicators.get(group, []):
            if isinstance(indicator, str) and not _checker_covers(indicator):
                errors.append(f"{filename}: indicators.{group} entry "
                              f"{indicator!r} is not matched by any scanner "
                              "pattern (checker drift)")
    return errors


def validate_dir(path):
    """Validate every ``*.json`` IOC file in a directory. Returns errors."""
    errors = []
    names = sorted(n for n in os.listdir(path) if n.endswith(".json"))
    if not names:
        return [f"{path}: no IOC .json files found"]
    for name in names:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*\.json", name):
            errors.append(f"{name}: filename must be a lowercase slug")
        try:
            with open(os.path.join(path, name), encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{name}: unreadable JSON ({exc})")
            continue
        errors.extend(validate_ioc(data, name))
    return errors


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    path = argv[0] if argv else "iocs"
    errors = validate_dir(path)
    for err in errors:
        print(f"ERROR {err}")
    if errors:
        print(f"{len(errors)} problem(s) in {path}")
        return 1
    print(f"ok: IOC feed in {path} is valid and in sync with the checker")
    return 0


if __name__ == "__main__":
    sys.exit(main())
