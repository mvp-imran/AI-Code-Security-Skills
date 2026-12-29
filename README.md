<div align="center">

![AI-Code-Security-Skills Hero Banner](./assets/hero-banner.svg)

<p>
  <img src="https://img.shields.io/badge/Scanner-27%20Rules-FB7185?style=for-the-badge" alt="27 Rules"/>
  <img src="https://img.shields.io/badge/SARIF-2.1.0-FBBF24?style=for-the-badge" alt="SARIF 2.1.0"/>
  <img src="https://img.shields.io/badge/Antigravity-Gemini-38BDF8?style=for-the-badge" alt="Antigravity"/>
  <img src="https://img.shields.io/badge/Claude-Anthropic-818CF8?style=for-the-badge" alt="Claude"/>
  <img src="https://img.shields.io/badge/ChatGPT-OpenAI-34D399?style=for-the-badge" alt="ChatGPT"/>
  <img src="https://img.shields.io/badge/License-MIT-94A3B8?style=for-the-badge" alt="MIT License"/>
</p>

<h3>Zero-trust AppSec skill, 27-rule AI-code &amp; slopsquatting scanner, and automated hooks for Antigravity, Claude, and ChatGPT.</h3>

[Live Interactive Scanner Page](https://mvp-imran.github.io/AI-Code-Security-Skills/) · [Security Skill (`SKILL.md`)](./skills/ai-code-security/SKILL.md) · [27-Rule CLI Scanner](./skills/ai-code-security/scripts/sec_scan.py) · [Secure Patterns](./skills/ai-code-security/references/secure_patterns.md)

</div>

---

## 4-Layer Zero-Trust Defense Pipeline

<div align="center">

![4-Layer Zero-Trust Defense Pipeline](./assets/security-pipeline.svg)

</div>

## What’s Inside

1. **FinOps-Lean Security Skill ([`skills/ai-code-security/SKILL.md`](./skills/ai-code-security/SKILL.md))** — Portable across **Antigravity**, **Claude / Claude Code**, and **ChatGPT / Codex** (~1,000 tokens loaded, ~46 tokens idle). Enforces the **AI-Code Top 10** and platform-specific guardrails.
2. **27-Rule Zero-Dependency Scanner ([`skills/ai-code-security/scripts/sec_scan.py`](./skills/ai-code-security/scripts/sec_scan.py))** — Pure Python 3 stdlib scanner catching:
   - **Secrets & Private Keys** (`SEC001–SEC003`): PEM keys, AWS/GitHub/AI API keys, hardcoded passwords.
   - **Execution & Injection** (`SEC004–SEC009`, `SEC013`): `shell=True`, `os.system`, `eval`/`exec`/`new Function`, `pickle.loads`, unsafe `yaml.load`, f-string/template SQLi, DOM XSS.
   - **Auth, Crypto & API Flaws** (`SEC010–SEC012`, `SEC014–SEC018`): `verify=False`, `jwt.decode()` bypasses, MD5/SHA1 passwords, `Math.random()` tokens, mass assignment (`req.body`), SSRF/open redirects, path traversal.
   - **LLM & Config Risks** (`SEC019–SEC023`): system-prompt injection, wildcard CORS, `curl | sh`, AI `TODO: add auth` placeholders, `DEBUG=True`.
   - **Anti-Slopsquatting & Supply Chain** (`DEP001–DEP004`): typosquatted npm/PyPI package detection, malicious `preinstall`/`postinstall` hooks, unpinned `*`/`latest`/URL dependencies.
   - Outputs **Markdown**, **JSON (`--json`)**, or **SARIF 2.1.0 (`--sarif`)** for GitHub Code Scanning.
3. **On-Demand Secure Remediation Patterns ([`skills/ai-code-security/references/secure_patterns.md`](./skills/ai-code-security/references/secure_patterns.md))** — Drop-in secure fixes and guardrail templates (`0` tokens until needed).
4. **Automated Enforcement Hooks ([`hooks/`](./hooks/))** — Drop-in Git [`pre-commit.sh`](./hooks/pre-commit.sh) blocker + Claude Code [`claude-settings.json`](./hooks/claude-settings.json) deny rules & auto-scan hook.
5. **Interactive Animated Security Page ([`docs/index.html`](./docs/index.html))** — Includes a **live in-browser AI-code vulnerability scanner** so anyone can test AI snippets instantly.

---

## Quick Start (60 Seconds)

### Antigravity (IDE, App & CLI)
```bash
mkdir -p .agents/skills
cp -r skills/ai-code-security .agents/skills/ai-code-security
python3 .agents/skills/ai-code-security/scripts/sec_scan.py . --fail-on high
```

### Claude / Claude Code
```bash
mkdir -p ~/.claude/skills
cp -r skills/ai-code-security ~/.claude/skills/ai-code-security

# Add deny rules (.env, *.pem, curl|sh) + PostToolUse scan hook
mkdir -p .claude && cp hooks/claude-settings.json .claude/settings.json
```

### ChatGPT / OpenAI Codex
```bash
mkdir -p .agents/skills
cp -r skills/ai-code-security .agents/skills/ai-code-security
```
*For ChatGPT Projects / Custom GPTs:* paste [`skills/ai-code-security/SKILL.md`](./skills/ai-code-security/SKILL.md) into Instructions.

### Local Git Pre-Commit Gate & SARIF CI
```bash
cp hooks/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
python3 skills/ai-code-security/scripts/sec_scan.py . --sarif > ai-security.sarif
```

---

## License

MIT — see [LICENSE](./LICENSE).
