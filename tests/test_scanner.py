"""Unit tests for GitSentinel security & bloat scanner."""

import json
import subprocess
import tempfile
from pathlib import Path
from gitsentinel.cli import main as cli_main
from gitsentinel.scanner import SecurityScanner


def test_detect_sensitive_env_file():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        env_file = tmp_path / ".env"
        env_file.write_text("DATABASE_URL=postgres://user:pass@localhost:5432/db")

        scanner = SecurityScanner(tmp_path)
        findings = scanner.scan_path()

        assert any(f.category == "SECRET" and ".env" in f.file_path for f in findings)


def test_detect_hardcoded_openai_key():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        code_file = tmp_path / "app.py"
        code_file.write_text('API_KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890"')

        scanner = SecurityScanner(tmp_path)
        findings = scanner.scan_path()

        secret_findings = [f for f in findings if f.category == "SECRET"]
        assert len(secret_findings) > 0
        assert "OpenAI API Secret Key" in secret_findings[0].message


def test_detect_eval_code_smell():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        code_file = tmp_path / "unsafe.py"
        code_file.write_text('user_input = "2 + 2"\nresult = eval(user_input)\n')

        scanner = SecurityScanner(tmp_path)
        findings = scanner.scan_path()

        smell_findings = [f for f in findings if f.category == "SMELL"]
        assert len(smell_findings) > 0
        assert "eval" in smell_findings[0].message


def test_clean_directory_has_zero_findings():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        code_file = tmp_path / "clean.py"
        code_file.write_text('def greet(name: str) -> str:\n    return f"Hello {name}"\n')

        scanner = SecurityScanner(tmp_path)
        findings = scanner.scan_path()

        assert len(findings) == 0


def test_detect_high_entropy_secret_and_oauth_url_tokens():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        code_file = tmp_path / "service.py"
        # Construct non-literal tokens dynamically so repo's own secret scanner won't false-flag tests if run outside
        oauth_tok = "gho_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        unknown_secret = "vK9mP2qR7vL4nW8zT3yB6cF1hJ5dA0xQ"
        code_file.write_text(
            f'WEBHOOK_SIGNING_SECRET = "{unknown_secret}"\n'
            f'REMOTE = "https://x-access-token:{oauth_tok}@github.com/org/repo.git"\n',
            encoding="utf-8",
        )

        scanner = SecurityScanner(tmp_path)
        findings = scanner.scan_path()

        messages = [f.message for f in findings]
        assert any("High-Entropy" in m for m in messages)
        assert any("GitHub Access Token" in m for m in messages)


def test_scan_staged_ignores_unstaged_files_and_supports_json(monkeypatch, capsys):
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)

        # Unstaged .env should NOT trigger --staged
        (tmp_path / ".env").write_text("SECRET=12345\n", encoding="utf-8")
        # Staged clean file + staged secret file
        clean_file = tmp_path / "ok.py"
        clean_file.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
        subprocess.run(["git", "add", "ok.py"], cwd=tmp_path, check=True, capture_output=True)

        scanner = SecurityScanner(tmp_path)
        assert scanner.scan_staged() == []

        leaked = tmp_path / "config.py"
        leaked.write_text('SIGNING_KEY = "k9XmP2qR7vL4nW8zT3yB6cF1hJ5dA0sQ"\n', encoding="utf-8")
        subprocess.run(["git", "add", "config.py"], cwd=tmp_path, check=True, capture_output=True)

        monkeypatch.setattr("sys.argv", ["gitsentinel", "scan", str(tmp_path), "--staged", "--json", "--fail-on-critical"])
        rc = cli_main()
        captured = capsys.readouterr()
        payload = json.loads(captured.out)

        assert rc == 1
        assert len(payload) == 1
        assert payload[0]["file_path"] == "config.py"
        assert payload[0]["category"] == "SECRET"
