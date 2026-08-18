"""Confirm that the complete offline course can run on this machine.

Run after ``pip install -r requirements.txt``:

    python check_setup.py

The check requires Python 3.11+, imports every course package, and executes the
deterministic capstone in memory. It makes no network request and needs no API key.
Exit status 0 means the learning path is ready; status 1 prints concrete fixes.
"""

from __future__ import annotations

import sys


def main() -> int:
    errors: list[str] = []
    print("GenAI Security setup")
    print(f"  Python: {sys.version.split()[0]}")
    if sys.version_info < (3, 11):
        errors.append("Python 3.11 or newer is required")

    try:
        import genai_security
        from hands_on.security_review import run_review

        print(f"  package: {genai_security.__name__} import OK")
        report = run_review()
        if not report["release_ready"]:
            errors.append("capstone self-check did not reach release-ready state")
        else:
            print("  capstone: deterministic control suite OK")
    except ImportError as error:
        errors.append(
            f"package import failed ({error}); run: pip install -r requirements.txt"
        )
    except Exception as error:  # Setup diagnostics should identify, not hide, failures.
        errors.append(f"capstone self-check failed: {type(error).__name__}: {error}")

    if errors:
        print("\nFix these before continuing:")
        for error in errors:
            print(f"  - {error}")
        return 1
    print("\nAll lessons are ready. No credentials or external services are required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
