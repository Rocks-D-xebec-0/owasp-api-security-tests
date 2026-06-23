"""
Main test runner.
Usage:
    python run_tests.py --token "eyJ..."
    python run_tests.py  # reads QUINTA_TOKEN env var
"""
import sys
import os
import argparse
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent

# ── Token ─────────────────────────────────────────────────────────
# Never hardcode a real JWT here — it is a credential. Provide it at
# runtime via --token or the QUINTA_TOKEN environment variable.
DEFAULT_TOKEN = ""


def parse_args():
    p = argparse.ArgumentParser(description="Quinta API Security Test Runner")
    p.add_argument("--token", default=None, help="JWT Bearer token")
    p.add_argument("--base-url", default="https://app-staging.quinta.im")
    p.add_argument("--test", default=None, help="Run specific test ID, e.g. A01 or TestAuthentication")
    p.add_argument("--no-report", action="store_true", help="Skip report generation")
    return p.parse_args()


def main():
    args = parse_args()
    token = args.token or os.environ.get("QUINTA_TOKEN") or DEFAULT_TOKEN

    if not token:
        print("\n[ERROR] No token provided. Get a fresh JWT from console-staging.quinta.im")
        print("        (DevTools > Application > Cookies > auth-token), then run:")
        print("          python run_tests.py --token eyJ...")
        print("        or:  set QUINTA_TOKEN=eyJ...  &&  python run_tests.py\n")
        sys.exit(1)

    # Inject token so conftest can pick it up
    os.environ["QUINTA_TOKEN"] = token

    print("=" * 60)
    print(" Quinta QHub API v3 – Messages: Contact Security Tests")
    print("=" * 60)
    print(f" Target  : {args.base_url}")
    print(f" Token   : {token[:30]}...")
    print("=" * 60)

    # Quick token validation
    try:
        import httpx
        r = httpx.get(
            f"{args.base_url}/api/v3/contacts",
            params={"limit": 1},
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=10,
        )
        if r.status_code == 401:
            print("\n[ERROR] Token rejected (401). Please provide a fresh token:")
            print("  python run_tests.py --token eyJ...\n")
            sys.exit(1)
        print(f" Token check: HTTP {r.status_code} OK\n")
    except Exception as e:
        print(f"[ERROR] Cannot reach {args.base_url}: {e}")
        sys.exit(1)

    # Build pytest command
    cmd = [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short", "--no-header"]
    if args.test:
        cmd += ["-k", args.test]

    # Run pytest via subprocess so output streams live
    result = subprocess.run(cmd, cwd=ROOT)

    if not args.no_report:
        # Import collector results via a plugin approach:
        # we re-use the ResultCollector that was populated during the test run.
        # For simplicity we trigger report generation inline after pytest.
        _generate_reports()

    sys.exit(result.returncode)


def _generate_reports():
    """
    After pytest runs, gather results from the collector stored in a temp JSON
    file written by the conftest plugin, then call generate().
    """
    results_file = ROOT / "reports" / ".results_cache.json"
    if not results_file.exists():
        print("\n[WARN] No results cache found – skipping HTML report generation.")
        print("       Run tests with the collector fixture to enable reports.")
        return

    import json
    from reports.generate import generate
    with open(results_file, encoding="utf-8") as f:
        results = json.load(f)
    generate(results)


if __name__ == "__main__":
    main()
