import pytest


@pytest.fixture(autouse=True)
def no_real_agent_folders(monkeypatch):
    """A developer's shell can point an agent at another folder. Tests must neither read nor write there."""
    for var in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "GEMINI_CLI_HOME", "XDG_CONFIG_HOME", "RIGSEAL_DIR"):
        monkeypatch.delenv(var, raising=False)
