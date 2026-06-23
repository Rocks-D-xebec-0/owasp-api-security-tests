"""
pytest plugin: saves ResultCollector data to .results_cache.json after the session,
then triggers HTML report generation.
Add to conftest.py via: pytest_plugins = ["conftest_plugin"]
"""
import json
from pathlib import Path

CACHE = Path(__file__).parent.parent / "reports" / ".results_cache.json"


def pytest_sessionfinish(session, exitstatus):
    """Called after whole test run finishes."""
    # Find the ResultCollector from the session's fixture manager
    try:
        collector = session._fixturemanager._arg2fixturedefs["collector"][0].cached_result
        if collector is None:
            return
        result_obj = collector[0]   # cached_result is (value, param, exc)
        results = result_obj.results

        # Serialise (b64 can be large but is a plain string)
        CACHE.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n[collector] Saved {len(results)} results to {CACHE}")
    except Exception as e:
        print(f"\n[collector] Could not save results: {e}")
