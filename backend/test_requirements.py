"""
Unit tests for backend/requirements.txt.

Verifies the dependency manifest stayed intact after the security fix:
every line is a properly pinned NAME==VERSION entry, the packages that
app.py actually imports are all declared, and (when installed in the test
environment) they are importable.
"""

import re
from pathlib import Path

import pytest

REQ = Path(__file__).resolve().parent / "requirements.txt"

# Packages app.py imports at module load, mapped to their requirements.txt names.
REQUIRED_PACKAGES = {
    "Flask": "3.0.3",
    "Flask-Cors": "4.0.1",
    "Flask-WTF": "1.2.1",
    "PyJWT": "2.9.0",
}

PINNED_LINE = re.compile(r"^[A-Za-z0-9_.\-]+==[A-Za-z0-9.!+\-*~<>()\[\]]+$")


def _raw_lines():
    return [
        ln.strip()
        for ln in REQ.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def test_requirements_exists_and_nonempty():
    assert REQ.is_file(), "backend/requirements.txt missing"
    assert _raw_lines(), "backend/requirements.txt is empty"


def test_all_lines_are_pinned_name_version():
    for line in _raw_lines():
        assert PINNED_LINE.match(line), f"unpinned/unparseable requirement line: {line!r}"


def test_critical_packages_declared_with_fix_versions():
    content = REQ.read_text(encoding="utf-8")
    for name, version in REQUIRED_PACKAGES.items():
        assert f"{name}=={version}" in content, f"missing pinned {name}=={version}"


def test_app_imports_are_declared():
    app_src = (Path(__file__).resolve().parent / "app.py").read_text(encoding="utf-8")
    # Compare package names case-insensitively and tolerate the hyphen/underscore
    # difference between PyPI distribution names and Python import names.
    req_lower = REQ.read_text(encoding="utf-8").lower()
    import_to_dist = {
        "flask": "flask",
        "flask_cors": "flask-cors",
        "flask_wtf": "flask-wtf",
        "jwt": "pyjwt",
    }
    for import_name, dist_name in import_to_dist.items():
        assert import_name in app_src, f"app.py no longer imports {import_name!r}"
        assert dist_name in req_lower, (
            f"requirements.txt does not declare {dist_name!r} (imported as {import_name!r})"
        )


@pytest.mark.parametrize("module_name", ["flask", "flask_cors", "flask_wtf", "jwt"])
def test_dependency_importable_when_installed(module_name):
    pytest.importorskip(module_name)
