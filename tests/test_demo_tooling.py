"""The demo script's own safety rails.

`tools/demo.py` prints credentials to the operator's terminal, because the
operator has to sign in with them, and it also writes a transcript that gets
committed as a rehearsal log. Those two jobs pull in opposite directions, and
getting it wrong once puts a token in git history forever. The redaction and
the save-time guard are therefore tested, not trusted.

The step functions drive Docker and are exercised by the rehearsals; what is
unit-tested here is everything that decides what gets written down.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(name: str):
    """Import a file from tools/ - it is a script, not part of the package."""
    path = REPO_ROOT / "tools" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_tools_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


demo = _load("demo")


class TestReadingEnvFiles:
    def test_reads_plain_pairs(self, tmp_path: Path) -> None:
        path = tmp_path / ".env"
        path.write_text("A=1\nB=two\n", encoding="utf-8")
        assert demo.read_env_file(path) == {"A": "1", "B": "two"}

    def test_a_missing_file_is_not_an_error(self, tmp_path: Path) -> None:
        assert demo.read_env_file(tmp_path / "nope") == {}

    def test_comments_and_blanks_are_skipped(self, tmp_path: Path) -> None:
        path = tmp_path / ".env"
        path.write_text("# a note\n\nA=1\n   \n", encoding="utf-8")
        assert demo.read_env_file(path) == {"A": "1"}

    def test_quotes_are_stripped(self, tmp_path: Path) -> None:
        path = tmp_path / ".env"
        path.write_text("A=\"quoted\"\nB='single'\n", encoding="utf-8")
        assert demo.read_env_file(path) == {"A": "quoted", "B": "single"}

    def test_a_value_may_contain_equals(self, tmp_path: Path) -> None:
        """Base64 tokens end in '=' and must survive the parse."""
        path = tmp_path / ".env"
        path.write_text("TOKEN=abc=def==\n", encoding="utf-8")
        assert demo.read_env_file(path) == {"TOKEN": "abc=def=="}

    def test_a_line_without_equals_is_ignored(self, tmp_path: Path) -> None:
        path = tmp_path / ".env"
        path.write_text("NOT_A_PAIR\nA=1\n", encoding="utf-8")
        assert demo.read_env_file(path) == {"A": "1"}


class TestTheTranscriptRedacts:
    def test_what_is_printed_can_differ_from_what_is_kept(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        transcript = demo.Transcript()
        transcript.say("TOKEN super-secret-value", logged="TOKEN (redacted)")
        printed = capsys.readouterr().out
        assert "super-secret-value" in printed
        assert "super-secret-value" not in "\n".join(transcript.lines)
        assert "TOKEN (redacted)" in transcript.lines

    def test_an_ordinary_line_is_kept_as_printed(self) -> None:
        transcript = demo.Transcript()
        transcript.say("53 alerts indexed")
        assert transcript.lines == ["53 alerts indexed"]


class TestTheSaveGuard:
    def test_a_clean_transcript_is_written(self, tmp_path: Path) -> None:
        transcript = demo.Transcript()
        transcript.say("all fine")
        path = transcript.save(tmp_path, "rehearsal", forbidden=["secret-token"])
        assert path.exists()
        assert path.read_text(encoding="utf-8") == "all fine\n"
        assert path.parent == tmp_path
        assert path.name.startswith("rehearsal-")
        assert path.suffix == ".log"

    def test_a_leaked_credential_refuses_the_save(self, tmp_path: Path) -> None:
        """The belt to the redaction's braces. If this ever fires in a real
        run it is a bug in demo.py, not something to work around."""
        transcript = demo.Transcript()
        transcript.say("oops secret-token leaked")
        with pytest.raises(SystemExit) as caught:
            transcript.save(tmp_path, "rehearsal", forbidden=["secret-token"])
        assert "credential" in str(caught.value)
        assert list(tmp_path.iterdir()) == []

    def test_an_empty_forbidden_value_never_matches(self, tmp_path: Path) -> None:
        """An unset credential is the empty string, which is in every file."""
        transcript = demo.Transcript()
        transcript.say("all fine")
        assert transcript.save(tmp_path, "rehearsal", forbidden=["", None or ""]).exists()

    def test_the_directory_is_created(self, tmp_path: Path) -> None:
        transcript = demo.Transcript()
        transcript.say("all fine")
        target = tmp_path / "docs" / "rehearsals"
        assert transcript.save(target, "rehearsal").parent == target


class TestWhichSecretsAreNamed:
    def test_provider_keys_are_on_the_never_print_list(self) -> None:
        for key in (
            "VIRUSTOTAL_API_KEY",
            "ABUSEIPDB_API_KEY",
            "MISP_API_KEY",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "LITELLM_MASTER_KEY",
            "LANGFUSE_SECRET_KEY",
            "POSTGRES_PASSWORD",
        ):
            assert key in demo.NEVER_PRINT

    def test_the_demo_credentials_are_not_provider_keys(self) -> None:
        """The demo generates these. It must never generate a provider key."""
        generated = {key for key, _ in demo.DEMO_CREDENTIALS}
        assert not generated & set(demo.NEVER_PRINT)

    def test_the_capability_secret_is_requested_but_never_printed(self) -> None:
        """It signs execution tokens, so the operator never needs to see it."""
        assert "CAPABILITY_SECRET" in {key for key, _ in demo.DEMO_CREDENTIALS}
        source = (REPO_ROOT / "tools" / "demo.py").read_text(encoding="utf-8")
        assert "(not shown - it signs execution tokens)" in source


class TestEnsuringCredentials:
    def test_missing_credentials_are_appended_not_rewritten(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_path = tmp_path / ".env"
        env_path.write_text(
            "API_ANALYST_TOKEN=already-here\nOPENAI_API_KEY=sk-do-not-touch\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(demo, "REPO_ROOT", tmp_path)
        for key, _ in demo.DEMO_CREDENTIALS:
            monkeypatch.delenv(key, raising=False)

        resolved = demo.ensure_credentials(demo.Transcript(), write=True)

        body = env_path.read_text(encoding="utf-8")
        assert "API_ANALYST_TOKEN=already-here" in body
        assert body.count("API_ANALYST_TOKEN=") == 1
        assert "sk-do-not-touch" in body
        assert resolved["API_ANALYST_TOKEN"] == "already-here"
        for key, _ in demo.DEMO_CREDENTIALS:
            assert resolved[key]

    def test_no_write_env_refuses_rather_than_guessing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(demo, "REPO_ROOT", tmp_path)
        for key, _ in demo.DEMO_CREDENTIALS:
            monkeypatch.delenv(key, raising=False)
        with pytest.raises(SystemExit) as caught:
            demo.ensure_credentials(demo.Transcript(), write=False)
        assert "--no-write-env" in str(caught.value)
        assert not (tmp_path / ".env").exists()

    def test_provider_keys_never_come_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        env_path = tmp_path / ".env"
        env_path.write_text(
            "\n".join(f"{key}=leak-{key}" for key, _ in demo.DEMO_CREDENTIALS)
            + "\nOPENAI_API_KEY=sk-leak\nLITELLM_MASTER_KEY=lm-leak\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(demo, "REPO_ROOT", tmp_path)
        resolved = demo.ensure_credentials(demo.Transcript(), write=True)
        assert set(resolved) == {key for key, _ in demo.DEMO_CREDENTIALS}
        assert "sk-leak" not in "".join(resolved.values())


class TestTheFailureDemoRemembersWhatItBroke:
    """Breaking an incident changes which incident is 'busiest', so the
    restore has to be told which one to put back rather than re-picking."""

    def test_state_round_trips(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        failure = _load("demo_failure")
        monkeypatch.setattr(failure, "STATE_PATH", tmp_path / ".demo-state.json")
        failure.remember("intel", "INC-abc123")
        assert failure.load_state() == {"intel": "INC-abc123"}
        failure.remember("gateway", "INC-def456")
        assert failure.load_state() == {"intel": "INC-abc123", "gateway": "INC-def456"}
        failure.forget("intel")
        assert failure.load_state() == {"gateway": "INC-def456"}

    def test_an_absent_state_is_not_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        failure = _load("demo_failure")
        monkeypatch.setattr(failure, "STATE_PATH", tmp_path / "nope.json")
        assert failure.load_state() == {}
        failure.forget("intel")
        assert failure.load_state() == {}

    def test_a_corrupt_state_file_is_ignored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / ".demo-state.json"
        path.write_text("not json at all", encoding="utf-8")
        failure = _load("demo_failure")
        monkeypatch.setattr(failure, "STATE_PATH", path)
        assert failure.load_state() == {}
