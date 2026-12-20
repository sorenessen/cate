import pytest


@pytest.fixture(autouse=True)
def no_real_limits_file(tmp_path_factory, monkeypatch):
    """Tests never read the safety limits of the machine they run on."""
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
    monkeypatch.delenv("CATE_LIMITS", raising=False)
