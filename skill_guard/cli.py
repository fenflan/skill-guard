import argparse, sys
from .scanner import scan_roots

def main(argv=None):
    ap = argparse.ArgumentParser(prog="skill-guard",
        description="Scan agent skill directories for malicious-campaign fingerprints.")
    ap.add_argument("roots", nargs="+", help="skill library directories to scan")
    ap.add_argument("--fail-on", choices=["low","medium","high"], default="high")
    args = ap.parse_args(argv)
    scanned, findings = scan_roots(args.roots)
    print(f"scanned {scanned} skills, {len(findings)} findings")
    order = {"low":0,"medium":1,"high":2}
    worst = -1
    for f in findings:
        print(f"[{f.severity.upper()}] {f.skill}: {f.rule}" + (f" ({f.detail})" if f.detail else ""))
        worst = max(worst, order[f.severity])
    if not findings:
        print("clean: no campaign fingerprints found")
    return 1 if worst >= order[args.fail_on] else 0

if __name__ == "__main__":
    sys.exit(main())
