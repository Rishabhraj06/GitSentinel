"""Security & repository bloat scanner for GitSentinel."""

import os
import re
import ast
import math
import subprocess
from collections import Counter
from pathlib import Path
from dataclasses import dataclass
from typing import List, Optional

# Secret detection patterns (Regex -> Description), ordered from specific to generic
SECRET_PATTERNS = [
    (r"AIzaSy[0-9A-Za-z\-_]{33}", "Google Gemini / API Key"),
    (r"sk-ant-[a-zA-Z0-9_\-]{30,}", "Anthropic Claude API Key"),
    (r"sk-[a-zA-Z0-9T3BlbkFJ]{20,}", "OpenAI API Secret Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (r"gh[opusr]_[0-9a-zA-Z]{36}", "GitHub Access Token"),
    (r"github_pat_[0-9a-zA-Z_]{82}", "GitHub Fine-Grained Token"),
    (r"sk_live_[0-9a-zA-Z]{24}", "Stripe Live Secret Key"),
    (r"xox[baprs]-[0-9a-zA-Z]{10,48}", "Slack Bot / User Token"),
    (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----", "Private Cryptographic Key"),
    (r"https?://[^/\s:@]+:[^/\s@]{8,}@[^\s/]+", "Embedded URL Credential"),
    (r"(?:api_key|secret_key|client_secret|auth_token)\s*=\s*['\"][0-9a-zA-Z\-_]{16,}['\"]", "Hardcoded Secret Assignment"),
]

_QUOTED_LITERAL_RE = re.compile(r"""(['"])([A-Za-z0-9+/=_\-!@#$%^&*]{20,})\1""")
_SECRET_CONTEXT_RE = re.compile(
    r"\b(?:key|secret|token|password|passwd|pwd|auth|bearer|credential|private|dsn|signing|webhook)\b",
    re.IGNORECASE,
)
_PLACEHOLDER_MARKERS = ("example", "placeholder", "changeme", "your_", "dummy", "xxxxxx", "test_token")

# Sensitive filenames that should never be committed
SENSITIVE_FILENAMES = {
    ".env", ".env.local", ".env.production", "id_rsa", "id_ecdsa", "id_ed25519",
    "credentials.json", "service-account.json", "client_secrets.json"
}

# Directories that indicate repository bloat if tracked
BLOAT_DIRECTORIES = {
    "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".next", "dist", "build"
}

# Max file size threshold (default: 5 MB)
DEFAULT_MAX_FILE_SIZE = 5 * 1024 * 1024

@dataclass
class Finding:
    category: str  # "SECRET", "BLOAT", "SMELL"
    severity: str  # "CRITICAL", "HIGH", "MEDIUM", "LOW"
    file_path: str
    line_number: Optional[int]
    message: str
    snippet: Optional[str] = None


class SecurityScanner:
    """Scans working directory or git files for security risks and repo bloat."""

    def __init__(self, root_dir: Path, max_file_size: int = DEFAULT_MAX_FILE_SIZE):
        self.root_dir = Path(root_dir)
        self.max_file_size = max_file_size

    def scan_path(self, target_path: Optional[Path] = None) -> List[Finding]:
        """Recursively scan a directory or file and return all findings."""
        base = Path(target_path) if target_path else self.root_dir
        findings: List[Finding] = []

        if base.is_file():
            findings.extend(self._scan_single_file(base))
            return findings

        for root, dirs, files in os.walk(base):
            # Skip .git directory
            if ".git" in dirs:
                dirs.remove(".git")

            # Check for bloat directories
            for d in list(dirs):
                if d in BLOAT_DIRECTORIES:
                    rel_dir = os.path.relpath(os.path.join(root, d), self.root_dir)
                    findings.append(Finding(
                        category="BLOAT",
                        severity="HIGH",
                        file_path=rel_dir,
                        line_number=None,
                        message=f"Untracked/staged bloat directory detected: '{d}'. Ensure it is in .gitignore."
                    ))

            for fname in files:
                fpath = Path(root) / fname
                findings.extend(self._inspect_file_entry(fpath, fname))

        return findings

    def scan_staged(self) -> List[Finding]:
        """Scan only git-staged added/modified files in the repository."""
        try:
            proc = subprocess.run(
                ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                cwd=self.root_dir,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            return []

        if proc.returncode != 0:
            return []

        findings: List[Finding] = []
        seen_bloat_dirs = set()
        for raw_rel in proc.stdout.splitlines():
            rel = raw_rel.strip()
            if not rel:
                continue
            rel_parts = Path(rel).parts
            for idx, part in enumerate(rel_parts[:-1]):
                if part in BLOAT_DIRECTORIES:
                    bloat_rel = os.path.join(*rel_parts[: idx + 1])
                    if bloat_rel not in seen_bloat_dirs:
                        seen_bloat_dirs.add(bloat_rel)
                        findings.append(Finding(
                            category="BLOAT",
                            severity="HIGH",
                            file_path=bloat_rel,
                            line_number=None,
                            message=f"Untracked/staged bloat directory detected: '{part}'. Ensure it is in .gitignore.",
                        ))
            fpath = self.root_dir / rel
            if fpath.is_file():
                findings.extend(self._inspect_file_entry(fpath, fpath.name))

        return findings

    def _inspect_file_entry(self, fpath: Path, fname: str) -> List[Finding]:
        """Run sensitive filename, size bloat, and content checks on a single file."""
        findings: List[Finding] = []
        rel_path = os.path.relpath(fpath, self.root_dir)

        if fname in SENSITIVE_FILENAMES or (fname.startswith(".env") and not fname.endswith(".example")):
            findings.append(Finding(
                category="SECRET",
                severity="CRITICAL",
                file_path=rel_path,
                line_number=None,
                message=f"Dangerous sensitive file detected: '{fname}'. Must be added to .gitignore.",
            ))

        try:
            size = fpath.stat().st_size
            if size > self.max_file_size:
                mb = size / (1024 * 1024)
                findings.append(Finding(
                    category="BLOAT",
                    severity="HIGH",
                    file_path=rel_path,
                    line_number=None,
                    message=f"File exceeds size threshold: {mb:.2f} MB (limit: {self.max_file_size / (1024*1024):.0f} MB).",
                ))
        except OSError:
            return findings

        if not self._is_binary(fpath) and size < self.max_file_size:
            findings.extend(self._scan_single_file(fpath))

        return findings

    def _scan_single_file(self, file_path: Path) -> List[Finding]:
        """Scan a text file for secret patterns, high-entropy strings, and code smells."""
        findings = []
        rel_path = os.path.relpath(file_path, self.root_dir)

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except OSError:
            return findings

        content = "".join(lines)

        # A. Secret pattern + Shannon entropy scanner
        for lineno, line in enumerate(lines, start=1):
            line_str = line.strip()
            if (line_str.startswith("#") or line_str.startswith("//")) and "example" in line_str.lower():
                continue

            matched_regex = False
            for pattern, desc in SECRET_PATTERNS:
                if re.search(pattern, line_str, re.IGNORECASE):
                    findings.append(Finding(
                        category="SECRET",
                        severity="CRITICAL",
                        file_path=rel_path,
                        line_number=lineno,
                        message=f"Potential leak detected: {desc}",
                        snippet=self._mask_secret(line_str),
                    ))
                    matched_regex = True
                    break

            if not matched_regex:
                entropy_msg = self._detect_high_entropy_secret(line_str)
                if entropy_msg:
                    findings.append(Finding(
                        category="SECRET",
                        severity="CRITICAL",
                        file_path=rel_path,
                        line_number=lineno,
                        message=entropy_msg,
                        snippet=self._mask_secret(line_str),
                    ))

        # B. Python Code Smell / AST checks
        if file_path.suffix == ".py":
            findings.extend(self._check_python_ast(content, rel_path))

        return findings

    @classmethod
    def _detect_high_entropy_secret(cls, line_str: str) -> Optional[str]:
        """Detect unknown high-entropy secret literals missed by fixed regexes."""
        has_secret_context = bool(_SECRET_CONTEXT_RE.search(line_str))
        for _, candidate in _QUOTED_LITERAL_RE.findall(line_str):
            low = candidate.lower()
            if any(marker in low for marker in _PLACEHOLDER_MARKERS):
                continue
            classes = sum([
                any(c.islower() for c in candidate),
                any(c.isupper() for c in candidate),
                any(c.isdigit() for c in candidate),
                any(not c.isalnum() for c in candidate),
            ])
            entropy = cls._shannon_entropy(candidate)
            if has_secret_context and len(candidate) >= 20 and entropy >= 3.7 and len(set(candidate)) >= 10:
                return f"Potential leak detected: High-Entropy Secret (Shannon entropy: {entropy:.2f})"
            if len(candidate) >= 28 and entropy >= 4.4 and classes >= 3:
                return f"Potential leak detected: High-Entropy Token (Shannon entropy: {entropy:.2f})"
        return None

    @staticmethod
    def _shannon_entropy(value: str) -> float:
        """Calculate Shannon entropy in bits per character."""
        if not value:
            return 0.0
        counts = Counter(value)
        total = len(value)
        return -sum((n / total) * math.log2(n / total) for n in counts.values())

    def _check_python_ast(self, content: str, rel_path: str) -> List[Finding]:
        """Parse Python AST to find dangerous anti-patterns like eval() or bare except."""
        findings = []
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return findings

        for node in ast.walk(tree):
            # Check dangerous eval/exec
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in ("eval", "exec"):
                    findings.append(Finding(
                        category="SMELL",
                        severity="HIGH",
                        file_path=rel_path,
                        line_number=node.lineno,
                        message=f"Dangerous dynamic code execution call: '{node.func.id}()'",
                        snippet=f"{node.func.id}(...)"
                    ))

            # Check bare except: pass
            if isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    findings.append(Finding(
                        category="SMELL",
                        severity="MEDIUM",
                        file_path=rel_path,
                        line_number=node.lineno,
                        message="Silent error suppression detected: 'except: pass'. Errors should be handled or logged.",
                        snippet="except: pass"
                    ))

        return findings

    @staticmethod
    def _is_binary(file_path: Path) -> bool:
        """Heuristic check for binary files."""
        try:
            with open(file_path, "rb") as f:
                chunk = f.read(1024)
                return b"\x00" in chunk
        except OSError:
            return False

    @staticmethod
    def _mask_secret(line: str) -> str:
        """Mask potential secrets in snippet output for safe display."""
        if len(line) > 80:
            line = line[:77] + "..."
        # Replace middle of suspected tokens with stars
        return re.sub(r"([a-zA-Z0-9_\-]{4})[a-zA-Z0-9_\-]{8,}([a-zA-Z0-9_\-]{4})", r"\1****\2", line)
