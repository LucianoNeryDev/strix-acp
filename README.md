# strix-acp

An [Agent Client Protocol](https://agentclientprotocol.com) server for
[Strix](https://github.com/usestrix/strix), the autonomous penetration-testing
agent. It lets any ACP editor — T3 Code, Zed, JetBrains, or your own client —
run a scan, continue it, and read findings as they land, instead of dropping to
a terminal.

Strix ships a TUI and a headless CLI, but no ACP entry point, so this project is
the bridge. It is a single JSON-RPC process over stdio, with no dependencies of
its own: everything that touches a target runs inside Strix's own Docker
sandbox.

## What it exposes

| Prompt | What happens |
| --- | --- |
| `https://example.com` | Fresh scan of that target, if it is authorized (see [Authorizing targets](#authorizing-targets)) |
| `/scan <target> [instructions]`, `/quick`, `/standard`, `/deep` | Fresh scan with that mode |
| any prompt with no target | Continues the session's current run |
| a prompt naming the run's own target or another host on that site | Continues that run, prompt kept as written |
| a prompt naming the run's target and another site | Continues the run and hands the other site to the agent as added scope, once that site is authorized too |
| a new thread or fork in a workspace that has runs | Inherits the newest run, so follow-up prompts continue it |
| `/resume [run\|path] [instruction]` | Continues a named run, a run directory, or the workspace's newest; only runs under this workspace's `strix_runs/` |
| `/new <target> [instructions]` | Forces a fresh run |
| `/runs` | Lists runs under the workspace, with finding counts |
| `/preflight [model]` | Checks model connectivity before a long scan |

Continuation uses Strix's own run state (`strix_runs/<run>/.state/`: `agents.json`,
`agents.db`, notes, todos, coverage). A resumed run keeps its name, its authorized
targets and its findings; new findings are added to the same report rather than
forking a new directory.

Model picker, reasoning effort, scan mode and scope mode are exposed as ACP config
options, so the client's model/options UI drives them.

## Authorizing targets

*Unreleased: on `dev`, not in 1.9.1. Release 1.9.1 scans any target a prompt
names, without a targets file.*

Strix attacks what it is pointed at, so strix-acp starts or resumes a run only
when every target is authorized. Any host-like word in a prompt counts as a
target: "compare with competitor.example" is refused unless that host is
listed. Nothing runs, and no Docker or model call is made, until all targets
pass.

- **The session's workspace** (the directory the client opened) and anything
  inside it may always be reviewed: that is a local, white-box scan of your own
  checkout.
- **Everything else** must be listed in the targets file,
  `$XDG_CONFIG_HOME/strix-acp/targets` (override with `STRIX_ACP_TARGETS`):

  ```text
  example.com                    # that host only, any scheme, port and path
  *.example.com                  # its subdomains, not example.com itself
  192.0.2.10                     # one IP address
  192.0.2.0/24                   # every address in a network
  https://github.com/org/repo    # a repository or URL prefix
  /home/me/src/app               # a local directory and everything below it
  ```

  Host names are never resolved, and a subdomain is not covered by its parent
  unless the `*.` entry is there. The file must belong to you and must not be
  writable by group or others; otherwise it is ignored.
- **Resumed runs** are checked too: the run's recorded targets and every target
  the follow-up prompt names. A follow-up cannot widen a run's scope without
  the same authorization a new run needs.
- **Ask mode** (`STRIX_ACP_AUTHORIZATION=ask`) also asks the user through the
  client's `session/request_permission` dialog for each unlisted target, with
  "Allow for this prompt" and "Reject" options. A rejected, cancelled or
  unanswered request refuses the prompt. Clients that approve permission
  requests automatically (for example a full-access mode) make this an
  automatic yes, so keep the default `allowlist` mode there.

What the agent then does inside the sandbox is Strix's own behaviour: the
adapter passes only authorized targets and says so in the instruction, but it
cannot stop the agent from following a link it finds.

## Requirements

- Strix installed (`uv tool install strix-agent`, or the release binary) and its
  Docker sandbox working: `strix --target ...` must run on its own first.
- A model and API key configured for Strix (`~/.strix/cli-config.json`, or the
  env file below).
- Python 3.11+ for the adapter itself.

## Install

```bash
uv tool install git+https://git.lucianonery.dev/LucianoNeryDev/strix-acp
# or from a checkout
uv tool install --editable .
```

Then point your ACP client at `strix-acp`. For T3 Code, add a provider instance
in `~/.t3/userdata/settings.json`:

```json
{
  "providerInstances": {
    "strix": {
      "driver": "acpRegistry",
      "displayName": "Strix",
      "enabled": true,
      "config": { "source": "local", "commandPath": "/home/you/.local/bin/strix-acp" }
    }
  }
}
```

Any ACP client that launches a command and speaks v1 works the same way.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `STRIX_PYTHON` | uv tool venv, else the `strix` shebang | Interpreter that has `strix` importable; the worker runs under it |
| `STRIX_BIN` | `strix` on `PATH` | Used to discover that interpreter |
| `STRIX_ACP_TARGETS` | `$XDG_CONFIG_HOME/strix-acp/targets` | Authorized targets, one per line (see above) |
| `STRIX_ACP_AUTHORIZATION` | `allowlist` | `ask` also offers the client's permission dialog for unlisted targets |
| `STRIX_ACP_STATE` | `$XDG_STATE_HOME/strix-acp/sessions` | Where per-session state is kept (mode 0600) |
| `STRIX_OPENCODE_GO_ENV` | `$XDG_CONFIG_HOME/strix-acp/opencode-go.env` | Env file holding `OPENCODE_GO_API_KEY` |
| `STRIX_OPENROUTER_ENV` | `$XDG_CONFIG_HOME/strix-acp/openrouter.env` | Env file holding `OPENROUTER_API_KEY` |

The model catalog (OpenCode Go and OpenRouter entries) lives in
`src/strix_acp/server.py`; add your own IDs there or select a model from the
client's list.

## How continuation works

Strix's own `--resume` restores a run from `strix_runs/<run>/.state/`, but its
`resume_instruction` travels through the coordinator mailbox and only the
*interactive* loop drains a mailbox — a headless resume replays the history and
never sees the new prompt. This adapter therefore appends the prompt to the root
agent's SDK session (`agents.db`) before the scan starts, which is the same write
the interactive path performs.

For the same reason the adapter persists a small per-session state file, so a
client that restarts and reopens a thread (`session/resume`) can rebuild the
session and keep working on the same run. A session with no state file adopts the
newest run in its workspace, targets included; so does a brand-new session, which
is what makes a forked thread continue its parent's run instead of rescanning
from zero.

Continuity is decided by site, not by string equality: `api.example.com`,
`https://example.com/login` and `example.com:8443` all belong to a run on
`example.com`. Continuity is not authorization: each of those must still be
authorized before the run resumes (`api.example.com` needs its own entry or
`*.example.com`). When a prompt names both that site and an authorized
unrelated host, the run continues and the other host is delivered to the agent
as additional scope. Only a prompt whose targets share no site with the run — or an
explicit `/scan`, `/quick`, `/standard`, `/deep`, `/new` — starts a fresh run.

## Security notes

- This is a tool for authorized testing. The adapter refuses any target that is
  not in your targets file or inside the session's workspace (see
  [Authorizing targets](#authorizing-targets)); scan only what you own or have
  written permission to test.
- The adapter reads the model key from the env file (or the environment) and
  hands it to the worker through the worker's environment, never through argv,
  where any local user could read it with `ps`. *Unreleased: release 1.9.1
  passes the key to the worker as `--api-key` on its command line.*
- *Unreleased:* worker stderr, worker error messages and internal errors are redacted before
  they reach the client: the key itself, secret-named environment values,
  `Bearer` values, URL passwords and common token shapes become `[redacted]`.
  JSON-RPC errors carry no traceback; a redacted one goes to the adapter's
  stderr.
- Per-session state contains working directories, run names and targets — no
  tokens. It is written mode 0600.
- *Unreleased:* a session is bound to the absolute `cwd` the client opened it with. `/resume`
  resolves only runs under that workspace's `strix_runs/` (no other directory,
  no `..`), and a session reopened in a different directory starts clean
  instead of carrying the old workspace's run and targets.
- A resumed run's prompt is written into that run's agent session, which is
  durable: the prompt becomes part of the run's history.

## Protocol

[docs/PROTOCOL.md](docs/PROTOCOL.md) (describes `dev`) lists the ACP methods, capabilities,
extensions, error codes and the worker's event stream. The session lifecycle is
validated against the ACP v1 JSON Schema in `tests/test_protocol_schema.py`.

## Development

```bash
python -m unittest discover -s tests -v
# with the ACP schema conformance test (needs jsonschema):
uv run --no-project --with jsonschema python -m unittest discover -s tests
```

The tests use a fake Strix interpreter (`STRIX_PYTHON`), so they need no Docker,
no model and no network beyond localhost. The two tests that run Strix's own
code (a preflight against a mock OpenCode Go endpoint, and resume delivery into
a real SDK session) are skipped unless Strix's Python is installed; point
`STRIX_PYTHON_REAL` at it if it is not under `~/.local/share/uv/tools/strix-agent`.

## License

MIT. If you use it, a credit to [Luciano Nery](https://lucianonery.dev) is
appreciated.
