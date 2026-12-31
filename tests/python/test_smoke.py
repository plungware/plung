"""Phase 0 smoke tests: pytest is wired into the CTest harness.

The real Python suite (PEP 249 conformance) grows in sdk/python during
Phase 4 — see docs/v1/roadmap/phase-4-python-sdk-e2e.md.
"""


def test_pytest_runs():
    assert True


def test_project_version_is_declared():
    # The Python SDK will bind to this version in Phase 4; for now assert
    # the Phase 0 version string exists in the C header it will wrap.
    from pathlib import Path

    header = Path(__file__).resolve().parents[2] / "include" / "plung" / "plung_version.h"
    assert header.is_file()
    text = header.read_text(encoding="utf-8")
    assert '#define PLUNG_VERSION_STRING "1.0.0-dev"' in text
