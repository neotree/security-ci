#!/usr/bin/env python3
"""Fail closed when a precision fix hides a known unsafe Semgrep example."""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


EXPECTED = {
    "js-ts-unsafe-raw-sql-template": 1,
    "javascript.express.security.audit.res-render-injection.res-render-injection": 2,
    "javascript.express.security.injection.raw-html-format.raw-html-format": 1,
    "javascript.browser.security.wildcard-postmessage-configuration.wildcard-postmessage-configuration": 1,
}


def main(report_path: str) -> int:
    try:
        report = json.loads(Path(report_path).read_text(encoding="utf-8"))
        errors = report.get("errors", [])
        results = report["results"]
        if errors or not isinstance(results, list):
            raise ValueError(f"scanner errors: {errors!r}")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"Semgrep precision report is missing or invalid: {exc}", file=sys.stderr)
        return 1

    safe = [r for r in results if Path(r.get("path", "")).name == "safe.txt"]
    unsafe = [r for r in results if Path(r.get("path", "")).name == "unsafe.txt"]
    counts = Counter()
    for result in unsafe:
        rule_id = result.get("check_id", "")
        for expected_id in EXPECTED:
            if rule_id == expected_id or rule_id.endswith("." + expected_id):
                counts[expected_id] += 1

    if safe or counts != Counter(EXPECTED):
        print(f"Semgrep precision regression: safe findings={[(r.get('check_id'), r.get('path')) for r in safe]!r}; "
              f"unsafe counts={dict(counts)!r}; expected={EXPECTED!r}", file=sys.stderr)
        return 1

    print("Semgrep precision fixtures passed: safe input clean, unsafe SQL/render/HTML/postMessage detected.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: check_semgrep_precision.py <semgrep-json-report>", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
