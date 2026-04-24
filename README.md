# shai-check

> **Shai-Hulud came for your lockfile. This tool tells you if it got in.**

`shai-check` is a zero-config CLI that audits a Node.js project for npm packages
compromised in the **Shai-Hulud supply-chain worm** and adjacent incidents. It
also sweeps your environment files for credentials that may have already been
exfiltrated and tells you — in plain English — what to rotate and in what order.

## What was Shai-Hulud?

In September 2025 a self-replicating worm dubbed **Shai-Hulud** tore through the
npm registry. It hijacked maintainer accounts, published trojanized versions of
~180 packages (`@ctrl/tinycolor`, `ngx-bootstrap`, `angulartics2`, various
`@nativescript-community/*` packages, and more), and used a postinstall payload
to scan every developer machine it landed on for cloud, CI, and git credentials.
Stolen tokens were posted to attacker-controlled public GitHub repositories
named **"Shai-Hulud"**, then reused to publish new trojanized packages from
other maintainer accounts — a genuine npm worm.

If you ran `npm install` against an affected version, you should assume any
secret reachable from that shell is burned. This tool helps you find out fast.

## Install

```bash
npx shai-check
# or
npm install -g shai-check && shai-check
```

## Usage

Run it in any project directory:

```bash
shai-check
shai-check --path ./some/app
shai-check --json > report.json
shai-check --no-secrets
shai-check --fix
```

### Flags

| Flag                | Description                                                   |
| ------------------- | ------------------------------------------------------------- |
| `--path <dir>`      | Path to scan (default: current directory)                     |
| `--json`            | Emit machine-readable JSON instead of pretty output           |
| `--no-secrets`      | Skip the env/secret sweep                                     |
| `--fix`             | Print exact shell commands to remove compromised packages     |
| `-v`, `--version`   | Print version and exit                                        |

### Exit codes

| Code | Meaning                                |
| ---- | -------------------------------------- |
| `0`  | Clean or LOW/MEDIUM severity           |
| `1`  | **CRITICAL** — compromise detected     |
| `2`  | Path not found                         |
| `3`  | Unexpected runtime error               |

## How it works

1. **Package discovery.** Reads `package-lock.json` (lockfile v1, v2, and v3)
   or falls back to walking `node_modules/` to enumerate every installed
   package + version.
2. **Compromise feed.** Queries, in order:
   - [Socket Security](https://docs.socket.dev/reference) if `SOCKET_API_TOKEN`
     is set in the environment
   - [GitHub Advisory Database](https://api.github.com/advisories) (malware
     advisories, npm ecosystem)
   - A bundled floor of Shai-Hulud IOCs in case both feeds are unreachable

   Feed responses are cached to `~/.shai-check-cache.json` for **1 hour** so
   repeated runs don't hammer the APIs or break under rate limits.
3. **Secret sweep.** Scans `.env`, `.env.local`, `.env.production`,
   `.env.development`, `.env.staging`, `.env.test`, `config/secrets.json`,
   `config/production.json`, and `firebase.json` for:
   - AWS access keys (`AKIA…`)
   - GitHub tokens (`ghp_`, `gho_`, `github_pat_`)
   - npm tokens (`npm_`)
   - OpenAI / Anthropic-style `sk-` keys
   - Stripe live keys (`sk_live_`, `pk_live_`)
   - Twilio account SIDs
   - Slack tokens (`xoxb`, `xoxp`, `xoxa`, `xoxr`, `xoxs`)
   - Google API keys (`AIza…`)
   - Generic `Bearer` tokens
4. **Severity.**
   - **CRITICAL** — any compromised package found, or compromised packages + secrets
   - **MEDIUM** — multiple secret patterns found
   - **LOW** — one secret, or no findings at all

## Output

```
  SHAI-CHECK REPORT — /path/to/project
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Packages scanned: 312
  ⚠️  COMPROMISED: @ctrl/tinycolor@4.1.1, ngx-bootstrap@19.0.3
  🔑 SECRETS FOUND: .env (2 patterns — rotate immediately)
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  SEVERITY:  CRITICAL

  Next steps:
   1. npm uninstall @ctrl/tinycolor ngx-bootstrap
   2. rm -rf node_modules package-lock.json && npm install
   3. Rotate GitHub Personal Access Token found in .env — Revoke at
      https://github.com/settings/tokens and audit recent activity.
```

## Build from source

```bash
git clone <repo>
cd shai-check
npm install
npm run build
node dist/index.js --path ../your-project
```

## Limitations

- Only inspects local files. Does **not** execute `npm audit` or mutate your
  project.
- The built-in IOC list is a floor — always prefer the live feed.
- Secret patterns are intentionally high-precision; low-entropy secrets (plain
  passwords) are out of scope by design to keep false positives down.
- Offline runs will miss any advisory published in the last hour.

## License

MIT.
