---
name: ai-code-security
description: Code Security Specialist for AI-generated code across Antigravity (Gemini), Claude, and ChatGPT. Use when writing, reviewing, or auditing AI code for injection, auth/IDOR flaws, hardcoded secrets, slopsquatted packages, SSRF, insecure defaults, or LLM prompt injection.
---

# AI-Generated Code Security Specialist

Prevent and fix vulnerabilities introduced by AI coding tools across **Antigravity (Gemini)**, **Claude (Claude Code)**, and **ChatGPT (Codex)** without slowing delivery.

## Non-Negotiable Guardrails
1. **Treat AI output as untrusted:** Never assume generated code enforces auth, validation, or safe defaults.
2. **Anti-Slopsquatting:** Verify exact package names, publishers, and popularity before installing—LLMs hallucinate package names attackers register.
3. **Zero secret leaks:** Never hardcode keys, print token/env files, or paste production secrets/PII into prompts; use env vars/secret managers.
4. **Fail closed:** Deny by default on auth, CORS, TLS, deserialization, and tool permissions.

## AI-Code Top 10 Audit Checklist
1. **Injection (SQLi / CMDi / XSS / SSTI):** Use parameterized SQL, `shell=False` arg arrays, context-aware escaping; ban `eval`/`innerHTML`/`dangerouslySetInnerHTML`.
2. **AuthN / AuthZ & IDOR:** Enforce auth + object ownership (`id = ? AND user_id = ?`) on every endpoint; never trust client-supplied user IDs/roles.
3. **Secrets & Placeholders:** Catch leaked tokens, `changeme`/`password123`, committed `.env`, and secrets in error logs.
4. **Supply Chain:** Pin versions/lockfiles; reject unverified packages and `curl | sh`.
5. **SSRF & Path Traversal:** Block private/metadata IPs (`169.254.169.254`, RFC1918, loopback); canonicalize paths (`path.resolve` inside root).
6. **Crypto, TLS & JWT:** Ban `verify=False`, `rejectUnauthorized: false`, `MD5`/`SHA1` for passwords, `Math.random()` for tokens, and unverified `jwt.decode` / `alg: none`. Use Argon2/bcrypt, CSPRNG, and pinned JWT algorithms.
7. **Deserialization & Prototype Pollution:** Ban `pickle.loads`, `yaml.load` (use `safe_load`), and unguarded deep merges (`__proto__`/`constructor`).
8. **Insecure Defaults:** Reject `CORS: *` with credentials, `DEBUG=True` in prod, missing rate limits/CSRF, and stack traces in responses.
9. **Mass Assignment & Races:** Allowlist mutable fields explicitly (never spread raw `req.body` into DB models); use atomic transactions for balance/state checks.
10. **LLM / Agent Security:** Isolate untrusted text from system/tool instructions, validate tool args strictly, and require confirmation for destructive/external actions.

## Platform Hardening *(Patterns & configs in `references/secure_patterns.md`)*
- **Antigravity (Gemini):** Put security invariants in `GEMINI.md`/`AGENTS.md`; use on-demand `SKILL.md`; never print `/opt/antigravity/tokens` or env secrets; review diffs and run scans in sandbox.
- **Claude (Claude Code):** Block `.env`/keys & unsafe shell commands via `.claude/settings.json` `permissions.deny`; wire `PreToolUse` hooks for secret/static scans; inspect diffs before applying.
- **ChatGPT (Codex / Custom GPTs):** Strip secrets/PII before prompting; enforce strict `json_schema` outputs; test generated code in isolated sandboxes; verify all suggested packages against official registries.

## Bundled Scanner (`scripts/sec_scan.py`)
Zero-dependency 27-rule scanner (code + `package.json`/`requirements.txt` slopsquatting & lifecycle hooks):
`python3 scripts/sec_scan.py <file_or_dir> [--fail-on high|critical] [--json | --sarif]`

## Review Output Format
Rank findings **`CRITICAL` → `HIGH` → `MEDIUM` → `LOW`**: `file:line`, 1-line exploit path, minimal secure patch, and concrete verification check.
