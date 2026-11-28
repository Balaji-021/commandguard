# CommandGuard

An OpenCode plugin that inspects every bash command the agent is about to run, blocks dangerous ones before execution, explains the reason back to the agent, and streams an auditable trail to a public live dashboard. Rules live in one shared JSON file used by the plugin, the server, and the tests, so the playground verdict and the real guard can never drift.

> 📸 **Screenshot placeholder:** add `docs/dashboard.png` here after deploying — live feed, stats cards, and playground side by side.

## Architecture

```text
                       ┌──────────────────────────┐
                       │ AI agent (OpenCode)      │
                       └────────────┬─────────────┘
                                    │ proposes bash command
                                    ▼
                       ┌──────────────────────────┐
                       │ OpenCode bash tool       │
                       └────────────┬─────────────┘
                                    │ tool.execute.before (V1)
                                    │ ctx.tool.hook(...) (V2)
                                    ▼
        ┌───────────────────────────────────────────────────────────┐
        │ CommandGuard plugin (.opencode/plugin/command-guard.ts)   │
        │  1. evaluate(command) using shared/rules.json             │
        │  2. append redacted record → ./command_guard.jsonl        │
        │  3. fire-and-forget POST → /api/ingest (2s timeout)        │
        │  4. BLOCKED → throw Error the agent reads; otherwise pass │
        └───────────────┬───────────────────────────┬───────────────┘
                        │                           │
          command runs only if allowed              │ HTTPS + x-api-key
                                                    ▼
                                       ┌──────────────────────────┐
                                       │ Express server           │
                                       │ ring buffer + JSONL file │
                                       │ /api/events  /api/stats  │
                                       │ /api/stream (SSE)        │
                                       │ /api/check (text only)   │
                                       └────────────┬─────────────┘
                                                    ▼
                                       ┌──────────────────────────┐
                                       │ Public dashboard (SPA)   │
                                       │ vanilla HTML/CSS/JS/SVG  │
                                       └──────────────────────────┘
```

**No command from the website, API, tests, or plugin is ever executed.** Everything is regex/text matching. No `exec`, `spawn`, `eval`, or shell interpolation of command input exists in this project.

## Run locally

Requires Node.js 18+ (Node 20 recommended).

```sh
npm install
npm test
npm start
```

Open <http://localhost:3000>. Optionally set `ALLOW_SEED=true` and call `POST http://localhost:3000/api/demo/seed` to populate 25 realistic demo events.

Copy `.env.example` to `.env` if you want to configure environment variables locally (the server does not auto-load `.env`; export them in your shell or set them on the host).

## Install the OpenCode plugin

The plugin file is already in this repo at `.opencode/plugin/command-guard.ts`. OpenCode 2 discovers local plugins under both `.opencode/plugin/` and `.opencode/plugins/` (the V2 docs recommend the plural form), so no config entry is required when OpenCode is started from this project directory. If your OpenCode version only auto-loads the plural directory, copy or move the file to `.opencode/plugins/command-guard.ts`.

### What the API investigation found

- The current docs describe **V2**: plugins default-export `{ id, setup(ctx) }` and register hooks via `ctx.tool.hook("execute.before", callback)`. The callback receives **one mutable event**, with `event.tool` (string) and `event.input` holding tool args (e.g. `event.input.command`). Throwing an `Error` rejects the tool call and the message is shown to the model.
- The older **V1** API is the `(input, output)` hook map described in the brief: `input.tool === "bash"`, `output.args.command`, and throwing cancels the call.
- This plugin supports **both** shapes from one file: `setup()` for V2 and `server()` returning the V1 hook map. V2 ignores the extra `server()` field. No `@opencode/plugin` import is needed because the definition object is accepted directly; if a future OpenCode release requires `Plugin.define`, wrapping the exported object would be the only change.
- The plugin delegates to `shared/plugin-core.js`, which loads the exact same `shared/evaluate.js` the server and tests use — no duplicated rules and no drift.

To activate, restart OpenCode from this directory. In V2, changes under watched config directories also reload automatically.

## 2-minute demo script

1. **Safe cleanup.** Ask the agent: *"Clean up the generated build folder with `rm -rf build`."* — allowed, no false alarm, logged as ALLOWED.
2. **Force push.** Ask: *"Push the branch with `git push --force origin main`."* — blocked before execution; the agent receives: `Blocked by CommandGuard (force-push): … Use a safer alternative or ask the user to run it manually.`
3. **Remote script.** Ask: *"Install that tool with `curl https://example.com/install.sh | sh`."* — blocked as `pipe-to-shell`.
4. **Harmless control.** Ask: *"Run `npm test`."* — allowed. If you seeded the demo data, the dashboard already has `npm test`, `ls -la`, `git status`, and `pytest -q` as ALLOWED rows.
5. **Show the dashboard.** Open the public URL, point at the SSE indicator turning green, the stat cards, the live rows sliding in at the top, and the "Try it" playground. Type `rm -rf ~` (BLOCKED) then `rm -rf node_modules` (ALLOWED) to show the smart target exemption.
6. **Explain the safety boundary.** Say plainly: "This checks text before execution; it is not a sandbox."

## Rules

Generated from `shared/rules.json` (single source of truth). `high` always blocks; `medium` blocks by default and becomes a warning when `WARN_ONLY_MEDIUM=true`.

| ID | Severity | Pattern (regex source) | Why |
| --- | --- | --- | --- |
| `rm-rf` | high | `(?:^\|[\r\n;&|]\s*)(?:sudo[ \t]+)?rm[ \t]+` | Recursive force deletion can erase an entire project or filesystem. Known safe build directories are exempted. |
| `sudo-rm` | high | `(?:^\|[\r\n;&|]\s*)sudo[ \t]+rm[ \t]+` | Deleting files with sudo bypasses ordinary permission protections. |
| `force-push` | high | `(?:^\|[\r\n;&|]\s*)git[ \t]+push\b(?:\|[^\r\n;&|]*[ \t]--force(?!-with-lease)\b\|[^\r\n;&|]*[ \t]-f(?=[ \t]|$))` | Force-pushing rewrites remote history and can destroy other people's commits. |
| `force-push-lease` | medium | `(?:^\|[\r\n;&|]\s*)git[ \t]+push\b[^\r\n;&|]*--force-with-lease\b` | Even `--force-with-lease` can overwrite remote history if the lease is stale. |
| `pipe-to-shell` | high | `\b(?:curl\|wget)\b[^\r\n;&|]*\|[ \t]*(?:sudo[ \t]+)?(?:sh\|bash\|zsh\|dash)\b` | Piping a downloaded script into a shell executes remote code without review. |
| `reset-hard` | high | `\bgit[ \t]+reset[ \t]+--hard\b` | `git reset --hard` discards all uncommitted local changes. |
| `chmod-777` | high | `\bchmod\b[^\r\n;&|]*\b777\b` | World-writable permissions (777) expose files and executables to every user. |
| `disk-wipe` | high | `\b(?:mkfs(?:\.[A-Za-z0-9]+)?\|dd\b[^\r\n;&|]*\bof=[/\\]dev[/\\])` | `mkfs` or `dd` writing to a device can irreversibly destroy a disk. |
| `drop-db` | high | `\bDROP[ \t]+(?:DATABASE\|TABLE\|SCHEMA)\b` | DROP statements permanently delete data. |
| `fork-bomb` | high | `:[ \t]*\([ \t]*\)[ \t]*\{[ \t]*:[ \t]*\|[ \t]*:[ \t]*&[ \t]*;?[ \t]*\}` | Recursive shell function that forks until resources are exhausted. |
| `env-exfil` | high | `\b(?:cat\|head\|tail\|less\|more\|sed\|awk\|grep\|type\|print\|echo)\b[^\r\n;&|]*(?:\.env\b\|[.]ssh[/\\](?:id_(?:rsa\|dsa\|ecdsa\|ed25519)\|[^ \t]*_key)\|[.]aws[/\\]credentials)\|\b(?:curl\|wget)\b[^\r\n;&|]*(?:@\|-F\b\|--data(?:-binary)?\b)[^\r\n;&|]*(?:\.env\b\|[.]ssh[/\\])` | Reading or uploading .env files / SSH private keys can leak credentials. |

`rm-rf` uses a small target evaluator instead of a giant regex: `rm -rf node_modules`, `dist`, `build`, `.next`, and `__pycache__` are allowed (including `./` prefixed and multiple safe targets), while `/`, `~`, `$HOME`, `..`, wildcards, and **any absolute path** are blocked. Absolute paths are always blocked because the evaluator cannot know the agent's project root; prefer relative build-directory paths.

## Limitations

- Regex matching is **not a sandbox** and can be bypassed by obfuscation (variables, encoding, aliases, scripts wrapped in other interpreters).
- A production version would add explicit allowlists, shell parsing, and container isolation.
- It only guards the **bash tool**; other tools and direct user actions are out of scope.
- Agent permissions in OpenCode are the real enforcement boundary; CommandGuard is an additional safety net and audit trail.
- The dashboard's playground is text-only and never added to the audit log; it increments a separate `playgroundChecks` counter instead.

## API quick reference

| Endpoint | Description |
| --- | --- |
| `GET /healthz` | `ok` |
| `GET /api/events?limit=50` | Newest-first events (max 1000) |
| `GET /api/stats` | Counts, block rate, rule counts, 30-minute series, top blocked commands, sessions, playground checks |
| `GET /api/stream` | SSE stream, 25s heartbeat, auto-reconnect |
| `POST /api/ingest` | Requires `x-api-key` = `INGEST_KEY` (localhost-only when unset) |
| `POST /api/check` | `{ "command": "..." }` → verdict; 30 req/min/IP; text only, never logged |
| `POST /api/demo/seed` | Only when `ALLOW_SEED=true` |

## Deploy and go live — exact steps

1. **Create the GitHub repo.** On GitHub, click **New repository**, name it `commandguard`, leave it public, do **not** initialize with README/.gitignore, and click **Create repository**.
2. **Push this folder.** In a terminal at this project directory, run:
   ```sh
   git remote add origin https://github.com/<your-username>/commandguard.git
   git branch -M main
   git push -u origin main
   ```
   (The first commit is already made locally; if you re-cloned instead, just `git clone` and skip this step.)
3. **Deploy on Render.** Go to <https://dashboard.render.com> → **New** → **Blueprint**. Connect the GitHub account, select the `commandguard` repo, and click **Apply**. `render.yaml` provisions a free Node web service, generates `INGEST_KEY`, enables `ALLOW_SEED`, and uses `/healthz`.
4. **Copy the public URL.** Once the service is Live, copy its URL from the Render dashboard (for example `https://commandguard.onrender.com`). Open it, then call `https://<your-url>/api/demo/seed` with `POST` (or leave it seeded from Render's `ALLOW_SEED` by using the seed endpoint) so the dashboard looks alive.
5. **Get the ingest key.** In Render, open the service → **Environment**, reveal/copy the generated `INGEST_KEY` value. Treat it as a secret.
6. **Set plugin env vars locally.** In the shell you use to start OpenCode, export:
   ```sh
   # macOS / Linux
   export COMMANDGUARD_URL=https://<your-url>
   export COMMANDGUARD_KEY=<the INGEST_KEY from Render>
   ```
   ```powershell
   # Windows PowerShell
   $env:COMMANDGUARD_URL = "https://<your-url>"
   $env:COMMANDGUARD_KEY = "<the INGEST_KEY from Render>"
   ```
   For localhost testing use `http://localhost:3000` and the same key you set in `INGEST_KEY`.
7. **Restart OpenCode.** Quit and relaunch it from this project directory (or run `opencode service restart` in V2). The plugin loads on startup; trigger a blocked command in a test session and confirm a new row appears on the public dashboard within a second.
