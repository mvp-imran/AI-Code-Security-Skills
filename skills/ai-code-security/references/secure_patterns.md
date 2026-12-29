# Secure Patterns & Platform Guardrails for AI-Generated Code

Load this reference when remediating vulnerabilities or configuring security guardrails in **Antigravity**, **Claude Code**, or **ChatGPT / Codex**.

---

## 1. Common AI-Generated Vulnerabilities → Secure Fixes

### SQL Injection (Parameterized Queries Only)
```python
# VULNERABLE (common AI shortcut)
cursor.execute(f"SELECT * FROM orders WHERE id = '{order_id}'")

# SECURE
cursor.execute("SELECT * FROM orders WHERE id = %s AND user_id = %s", (order_id, current_user.id))
```

### Command Injection (`shell=False` + Arg List)
```python
# VULNERABLE
subprocess.run(f"convert {user_filename} out.png", shell=True, check=True)

# SECURE
subprocess.run(["convert", safe_path, "out.png"], shell=False, check=True)
```

### Path Traversal (Canonical Root Check)
```javascript
// SECURE (Node.js)
const path = require("path");
function resolveInside(baseDir, userPath) {
  const root = path.resolve(baseDir) + path.sep;
  const target = path.resolve(baseDir, userPath);
  if (!target.startsWith(root)) throw new Error("Path traversal blocked");
  return target;
}
```

### SSRF Protection (Block Private & Metadata IPs)
```python
import ipaddress, socket
from urllib.parse import urlparse

def validate_public_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid URL scheme/host")
    for info in socket.getaddrinfo(parsed.hostname, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"Blocked non-public IP: {ip}")
    return url
```

### JWT Verification (Pin Algorithm & Signature)
```javascript
// VULNERABLE: jwt.decode(token) skips signature check
// SECURE
const payload = jwt.verify(token, process.env.JWT_PUBLIC_KEY, {
  algorithms: ["RS256"],
  issuer: "your-app",
  audience: "your-api",
});
```

### Mass Assignment (Explicit Field Allowlist)
```javascript
// VULNERABLE: await User.update(req.body, { where: { id: userId } });
// SECURE
const { displayName, bio } = req.body;
await User.update({ displayName, bio }, { where: { id: userId } });
```

---

## 2. Platform Guardrail Configurations

### Antigravity (`GEMINI.md` / `AGENTS.md` Snippet)
```markdown
## Security Invariants
- Never hardcode secrets, tokens, or credentials; read from environment/secret manager.
- Verify every new package exists in official registry before adding to lockfiles.
- Use parameterized SQL, `shell=False` arg arrays, canonical path checks, and ownership checks on every DB query.
- Run `python3 .agents/skills/ai-code-security/scripts/sec_scan.py . --fail-on high` before finalizing changes.
```

### Claude Code (`.claude/settings.json` Deny Rules)
```json
{
  "permissions": {
    "deny": [
      "Read(./.env)",
      "Read(./.env.*)",
      "Read(./secrets/**)",
      "Read(**/*.pem)",
      "Read(**/*.key)",
      "Bash(curl * | sh*)",
      "Bash(wget * | sh*)",
      "Bash(rm -rf /*)"
    ]
  }
}
```

### ChatGPT / OpenAI API Prompt-Injection Defense
- Keep untrusted user/document text strictly in `user` / tool-result messages—never interpolate it into `system`/`developer` instructions.
- Validate all tool calls server-side against allowlists, ownership rules, and strict JSON schemas before execution.
