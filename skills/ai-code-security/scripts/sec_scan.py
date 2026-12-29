#!/usr/bin/env python3
"""AI-Generated Code Security Scanner (zero external dependencies, Python 3 stdlib).

Detects vulnerabilities commonly introduced by AI coding assistants (Antigravity, Claude, ChatGPT):
- Hardcoded secrets, private keys & placeholder credentials
- SQLi, Command Injection, XSS, SSTI, eval/exec/new Function, unsafe deserialization
- TLS & JWT verification bypasses, weak crypto/RNG, mass assignment, SSRF/open redirects
- LLM system-prompt injection patterns
- Supply-chain & slopsquatting checks on package.json and requirements.txt
- Supports CLI Markdown, JSON (--json), and GitHub Code Scanning SARIF 2.1.0 (--sarif).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "coverage",
    ".idea",
}

SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".java", ".kt", ".rb", ".php", ".cs", ".rs",
    ".sh", ".bash", ".yml", ".yaml", ".json", ".env", ".toml", ".tf",
}

# Popular PyPI & npm packages frequently targeted by typosquatting / AI slopsquatting.
POPULAR_PACKAGES = {
    "requests", "flask", "django", "fastapi", "uvicorn", "pydantic", "numpy", "pandas",
    "scipy", "torch", "transformers", "openai", "anthropic", "boto3", "sqlalchemy",
    "celery", "redis", "pyyaml", "cryptography", "pillow", "httpx", "aiohttp", "pytest",
    "express", "lodash", "axios", "react", "next", "dotenv", "jsonwebtoken", "bcrypt",
    "bcryptjs", "mongoose", "prisma", "zod", "cors", "helmet", "webpack", "vite",
    "typescript", "eslint", "prettier", "chalk", "commander", "puppeteer", "playwright",
}


@dataclass
class Finding:
    severity: str
    rule_id: str
    file: str
    line: int
    message: str
    remediation: str
    snippet: str


RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    # CRITICAL: Secrets & Private Keys
    (
        "CRITICAL", "SEC001",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Hardcoded private key detected.",
        "Remove key from source, rotate immediately, and load from a secret manager.",
    ),
    (
        "CRITICAL", "SEC002",
        re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b"),
        "Potential hardcoded cloud or AI API key detected.",
        "Revoke/rotate the exposed key and inject it via environment variables or a vault.",
    ),
    (
        "CRITICAL", "SEC003",
        re.compile(r"(?i)\b(?:api_?key|secret_?key|password|passwd|jwt_?secret|access_?token)\s*[:=]\s*['\"](?!\s*$|changeme|your[_-]|example|placeholder|<|\$\{)[A-Za-z0-9!@#$%^&*_+=-]{8,}['\"]"),
        "Hardcoded secret or password literal assigned in source code.",
        "Read credentials from environment variables or a managed secret store.",
    ),
    # CRITICAL: Execution & Deserialization
    (
        "CRITICAL", "SEC004",
        re.compile(r"\bsubprocess\.(?:run|Popen|call|check_call|check_output)\([^)]*shell\s*=\s*True"),
        "Command injection risk: subprocess invoked with shell=True.",
        "Pass an argument list with shell=False and validate user-supplied inputs.",
    ),
    (
        "CRITICAL", "SEC005",
        re.compile(r"\b(?:os\.system|child_process\.exec)\s*\("),
        "Shell execution sink (os.system / child_process.exec) risks command injection.",
        "Use subprocess.run([...], shell=False) or child_process.execFile with fixed args.",
    ),
    (
        "CRITICAL", "SEC006",
        re.compile(r"(?<!\.)\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\("),
        "Dynamic code execution via eval()/exec()/new Function().",
        "Replace with safe parsing (json.loads, ast.literal_eval) or explicit dispatch maps.",
    ),
    (
        "CRITICAL", "SEC007",
        re.compile(r"\bpickle\.loads?\s*\("),
        "Unsafe deserialization with Python pickle can trigger remote code execution.",
        "Use JSON or another data-only serialization format with strict schema validation.",
    ),
    (
        "HIGH", "SEC008",
        re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "Unsafe yaml.load() without SafeLoader can execute arbitrary Python objects.",
        "Use yaml.safe_load() instead.",
    ),
    # HIGH: SQL Injection
    (
        "HIGH", "SEC009",
        re.compile(r"(?i)(?:f['\"]|`)\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"`]*\{[^}]+\}"),
        "Potential SQL injection: dynamic variable interpolated into SQL query string.",
        "Use parameterized queries / prepared statements with bound parameters.",
    ),
    # HIGH: TLS & JWT Verification Bypasses
    (
        "HIGH", "SEC010",
        re.compile(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?)"),
        "TLS certificate verification disabled (MITM vulnerability).",
        "Remove verification bypass and configure proper CA certificates.",
    ),
    (
        "HIGH", "SEC011",
        re.compile(r"(?:verify_signature['\"]?\s*:\s*False|algorithms\s*=\s*\[[^\]]*['\"]none['\"])", re.I),
        "JWT signature verification disabled or insecure 'none' algorithm allowed.",
        "Always verify JWT signatures with an explicit allowlisted algorithm (e.g., RS256/ES256).",
    ),
    (
        "HIGH", "SEC012",
        re.compile(r"\bjwt\.decode\s*\([^)]*\)"),
        "jwt.decode() called — verify whether signature verification is enforced (in JS jsonwebtoken, decode() skips verification).",
        "In JS/TS use jwt.verify(token, key, { algorithms: ['RS256'] }); in Python pass algorithms=[...] without verify_signature=False.",
    ),
    # HIGH: XSS & Weak Crypto/RNG
    (
        "HIGH", "SEC013",
        re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\bdocument\.write\s*\()"),
        "Potential DOM XSS sink detected.",
        "Use textContent/safe templating, or sanitize HTML strictly with DOMPurify.",
    ),
    (
        "HIGH", "SEC014",
        re.compile(r"(?i)(?:md5|sha1)\b.*(?:pass|pwd|secret|token)|(?:pass|pwd|secret|token).*(?:md5|sha1)\b"),
        "Weak hash algorithm (MD5/SHA1) used in password or token context.",
        "Use Argon2id, bcrypt, or scrypt for passwords and HMAC-SHA256+ for tokens.",
    ),
    (
        "HIGH", "SEC015",
        re.compile(r"(?i)Math\.random\(\).*(?:token|secret|key|auth|session|nonce|csrf)|(?:token|secret|key|auth|session|nonce|csrf).*Math\.random\(\)"),
        "Non-cryptographic Math.random() used for security-sensitive value.",
        "Use crypto.randomBytes() / crypto.randomUUID() or Python secrets module.",
    ),
    # HIGH: Mass Assignment, SSRF / Open Redirect, Path Traversal
    (
        "HIGH", "SEC016",
        re.compile(r"\b(?:\.create|\.update|\.findOneAndUpdate|\.insertOne)\s*\(\s*req\.body\b|\*\*\s*request\.(?:json|form|data)\b"),
        "Potential mass assignment: raw request payload passed directly into model/ORM write.",
        "Explicitly allowlist permitted fields before writing to the database.",
    ),
    (
        "HIGH", "SEC017",
        re.compile(r"\b(?:requests\.(?:get|post|put|delete)|fetch|axios\.(?:get|post)|res\.redirect)\s*\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form|json))"),
        "Potential SSRF or Open Redirect: unvalidated request input passed directly as URL.",
        "Validate URL scheme/allowlist hostnames and block private/metadata IP ranges (169.254.169.254, RFC1918).",
    ),
    (
        "HIGH", "SEC018",
        re.compile(r"\b(?:open|fs\.readFile(?:Sync)?|fs\.writeFile(?:Sync)?)\s*\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|form))"),
        "Potential path traversal: user-controlled request input used in file path.",
        "Canonicalize with path.resolve()/Path.resolve() and assert the result stays inside a fixed root directory.",
    ),
    # MEDIUM: LLM Prompt Injection, CORS, Supply Chain, Placeholders, Debug
    (
        "MEDIUM", "SEC019",
        re.compile(r"(?i)['\"]role['\"]\s*:\s*['\"]system['\"][^}\n]*(?:f['\"]|`|\+\s*(?:user|req\.|request\.|input))"),
        "Potential LLM prompt injection: dynamic/untrusted data interpolated into system prompt.",
        "Keep system instructions static; place untrusted user/document content strictly in user/tool messages.",
    ),
    (
        "MEDIUM", "SEC020",
        re.compile(r"(?i)(?:Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]|cors\(\s*\{\s*origin\s*:\s*(?:true|['\"]\*['\"]))"),
        "Over-permissive wildcard CORS configuration.",
        "Restrict CORS to an explicit allowlist of trusted origins.",
    ),
    (
        "MEDIUM", "SEC021",
        re.compile(r"\b(?:curl|wget)\b[^|\n]+\|\s*(?:sudo\s+)?(?:ba)?sh\b"),
        "Unverified remote script piped directly to shell.",
        "Download the script, verify its SHA-256 checksum/signature, and inspect before running.",
    ),
    (
        "MEDIUM", "SEC022",
        re.compile(r"(?i)\b(?:TODO|FIXME)\b.*(?:auth|security|validate|sanitize|permission|encrypt)"),
        "Unfinished AI security placeholder comment (TODO/FIXME).",
        "Implement and test the missing security control before merging.",
    ),
    (
        "LOW", "SEC023",
        re.compile(r"\bDEBUG\s*=\s*True\b"),
        "Debug mode hardcoded to True.",
        "Drive debug flags from environment variables defaulting to False in production.",
    ),
]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = curr
    return prev[-1]


def check_typosquat(pkg_name: str) -> str | None:
    clean = pkg_name.lower().strip()
    if clean.startswith("@") and "/" in clean:
        clean = clean.split("/", 1)[1]
    if clean in POPULAR_PACKAGES or len(clean) < 4:
        return None
    for popular in POPULAR_PACKAGES:
        if levenshtein(clean, popular) == 1:
            return popular
    return None


def scan_package_json(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return findings
    if not isinstance(data, dict):
        return findings

    # Check risky install lifecycle scripts
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and re.search(r"\b(curl|wget|bash|sh|powershell|node\s+-e|python)\b", cmd, re.I):
                findings.append(
                    Finding(
                        severity="HIGH",
                        rule_id="DEP001",
                        file=rel,
                        line=1,
                        message=f"Suspicious npm lifecycle hook '{hook}' executes shell/network commands.",
                        remediation="Audit lifecycle scripts carefully and run npm install --ignore-scripts in untrusted repos.",
                        snippet=f'"{hook}": "{cmd[:80]}"',
                    )
                )

    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            if not isinstance(ver, str):
                continue
            near = check_typosquat(name)
            if near:
                findings.append(
                    Finding(
                        severity="HIGH",
                        rule_id="DEP002",
                        file=rel,
                        line=1,
                        message=f"Potential slopsquatted/typosquatted npm package '{name}' (edit distance 1 from '{near}').",
                        remediation=f"Verify '{name}' on npmjs.com before installing; did you mean '{near}'?",
                        snippet=f'"{name}": "{ver}"',
                    )
                )
            if ver.strip() in ("*", "latest") or ver.startswith(("http://", "https://", "git+")):
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        rule_id="DEP003",
                        file=rel,
                        line=1,
                        message=f"Unpinned or remote URL npm dependency '{name}': '{ver}'.",
                        remediation="Pin an exact semver version and commit package-lock.json.",
                        snippet=f'"{name}": "{ver}"',
                    )
                )
    return findings


def scan_requirements_txt(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("-"):
            continue
        if s.startswith(("http://", "https://", "git+")):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    rule_id="DEP003",
                    file=rel,
                    line=idx,
                    message="Direct URL/Git dependency in requirements file.",
                    remediation="Install verified registry packages with pinned versions and hashes (--require-hashes).",
                    snippet=s[:100],
                )
            )
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)", s)
        if not m:
            continue
        pkg = m.group(1)
        near = check_typosquat(pkg)
        if near:
            findings.append(
                Finding(
                    severity="HIGH",
                    rule_id="DEP002",
                    file=rel,
                    line=idx,
                    message=f"Potential slopsquatted/typosquatted PyPI package '{pkg}' (edit distance 1 from '{near}').",
                    remediation=f"Verify '{pkg}' on pypi.org before installing; did you mean '{near}'?",
                    snippet=s[:100],
                )
            )
        if "==" not in s:
            findings.append(
                Finding(
                    severity="LOW",
                    rule_id="DEP004",
                    file=rel,
                    line=idx,
                    message=f"Unpinned Python dependency '{pkg}'.",
                    remediation="Pin exact versions (e.g., pkg==1.2.3) or use a lockfile.",
                    snippet=s[:100],
                )
            )
    return findings


def should_scan(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env") or name == "requirements.txt" or name.startswith("requirements-"):
        return True
    return path.suffix.lower() in SCAN_EXTENSIONS


def scan_file(path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    rel = str(path.relative_to(root)) if path != root else path.name
    lname = path.name.lower()

    if lname == "package.json":
        findings.extend(scan_package_json(path, rel))
    elif lname == "requirements.txt" or (lname.startswith("requirements-") and lname.endswith(".txt")):
        return scan_requirements_txt(path, rel)

    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    is_js = path.suffix.lower() in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or "sec-scan:ignore" in stripped:
            continue
        for severity, rule_id, pattern, message, remediation in RULES:
            # Skip SEC012 on Python files where jwt.decode() verifies signatures by default unless verify_signature=False (caught by SEC011)
            if rule_id == "SEC012" and not is_js:
                continue
            if pattern.search(line):
                findings.append(
                    Finding(
                        severity=severity,
                        rule_id=rule_id,
                        file=rel,
                        line=idx,
                        message=message,
                        remediation=remediation,
                        snippet=stripped[:120],
                    )
                )
    return findings


def collect_targets(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            p = Path(dirpath) / fname
            if should_scan(p):
                files.append(p)
    return sorted(files)


def to_sarif(findings: list[Finding]) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI-Code-Security-Scanner",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/mvp-imran/AI-Code-Security-Skills",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": SARIF_LEVEL[f.severity],
                        "message": {"text": f"{f.message} Fix: {f.remediation}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-Generated Code Security Scanner")
    parser.add_argument("target", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    parser.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 for GitHub Code Scanning")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit non-zero if any finding meets or exceeds this severity",
    )
    args = parser.parse_args()

    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    root = target if target.is_dir() else target.parent
    files = collect_targets(target)
    all_findings: list[Finding] = []
    for f in files:
        if f.resolve() == Path(__file__).resolve():
            continue
        all_findings.extend(scan_file(f, root))

    all_findings.sort(key=lambda x: (-SEVERITY_RANK[x.severity], x.file, x.line))

    if args.sarif:
        print(json.dumps(to_sarif(all_findings), indent=2))
    elif args.json:
        print(
            json.dumps(
                {
                    "scanned_files": len(files),
                    "total_findings": len(all_findings),
                    "findings": [asdict(f) for f in all_findings],
                },
                indent=2,
            )
        )
    else:
        print(f"## AI Code Security Scan (`{target.name}`)")
        print(f"- **Files scanned:** {len(files)} | **Findings:** {len(all_findings)}")
        if not all_findings:
            print("- Clean: no common AI-generated security flaws detected.")
        else:
            for item in all_findings:
                print(f"\n### [{item.severity}] {item.rule_id} — `{item.file}:{item.line}`")
                print(f"- **Issue:** {item.message}")
                print(f"- **Code:** `{item.snippet}`")
                print(f"- **Fix:** {item.remediation}")

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on.upper()]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in all_findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
