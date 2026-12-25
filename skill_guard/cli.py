import argparse, json, sys
from . import __version__
from .scanner import scan_roots

ORDER = {"low": 0, "medium": 1, "high": 2}


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="skill-guard",
        description="Scan agent skill directories for malicious-campaign fingerprints.")
    ap.add_argument("roots", nargs="+",
                    help="skill library directories (or single skill dirs) to scan")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"], default="high",
                    help="exit non-zero when a finding at/above this severity exists")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--min-severity", choices=["low", "medium", "high"], default="low",
                    help="only show findings at/above this severity")
    ap.add_argument("--version", action="version",
                    version=f"skill-guard {__version__}")
    args = ap.parse_args(argv)

    try:
        scanned, findings = scan_roots(args.roots)
    except OSError as exc:
        print(f"skill-guard: error: {exc}", file=sys.stderr)
        return 2
    worst = max((ORDER[f.severity] for f in findings), default=-1)
    shown = [f for f in findings if ORDER[f.severity] >= ORDER[args.min_severity]]
    shown.sort(key=lambda f: (-ORDER[f.severity], f.skill, f.rule))

    if args.json:
        print(json.dumps({
            "scanned": scanned,
            "findings": [f.as_dict() for f in shown],
            "counts": {s: sum(1 for f in findings if f.severity == s)
                       for s in ORDER},
        }, indent=2))
    else:
        counts = {s: sum(1 for f in findings if f.severity == s) for s in ORDER}
        print(f"scanned {scanned} skills, {len(findings)} findings "
              f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']})")
        for f in shown:
            print(f"[{f.severity.upper()}] {f.skill}: {f.rule}"
                  + (f" ({f.detail})" if f.detail else ""))
        if not findings:
            print("clean: no campaign fingerprints found")
    return 1 if worst >= ORDER[args.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
