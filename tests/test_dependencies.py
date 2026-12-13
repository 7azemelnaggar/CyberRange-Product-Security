"""CR-019 regression: known-vulnerable framework versions must not come back."""
from importlib.metadata import version


def _v(pkg):
    return tuple(int(p) for p in version(pkg).split(".")[:3])


def test_flask_is_patched():
    # PYSEC-2026-1377 / PYSEC-2026-2151 fixed in 3.1.3
    assert _v("flask") >= (3, 1, 3)


def test_werkzeug_is_patched():
    # PYSEC-2026-2044/2046/2320/4312 fixed in 3.1.9
    assert _v("werkzeug") >= (3, 1, 9)
