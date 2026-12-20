# Protocol reference

strix-acp is an [Agent Client Protocol](https://agentclientprotocol.com) agent:
the client (an editor) starts `strix-acp` as a child process and talks to it in
JSON-RPC 2.0. This page describes what the adapter implements, what it adds, and
what it leaves out. Items marked *unreleased* are on `dev` and not yet in a
tagged release.

## Transport

- One JSON-RPC 2.0 object per line, UTF-8, on stdin (client to agent) and stdout
  (agent to client). Batches are not supported: any line that is valid JSON but
  not an object gets `-32600 Invalid request` with `id: null`.
- stderr is the adapter's log. It never carries protocol messages. Internal
  errors write a redacted traceback there.
- Requests are handled in arrival order on the reading thread, except
  `session/prompt`, which runs on its own thread so that `session/cancel` and
  other requests are still read while a scan runs.

## Compatibility

- Protocol version **1**. `initialize` always answers `protocolVersion: 1`.
- Every message in the main session lifecycle is validated against the ACP JSON
  Schema, release `schema-v1.39.0`
  (`agentclientprotocol/agent-client-protocol` commit `0514d64`, 2026-12-16),
  by `tests/test_protocol_schema.py`. That covers initialize, session/new,
  set_mode, set_config_option, prompt (with streamed thoughts, tool calls and
  findings), session/request_permission, session/resume and session/close. The
  subset of the schema it uses is in `tests/fixtures/acp-schema/`
  (Apache-2.0).
- Client compatibility is **not tested** beyond that schema check. The adapter
  is used day to day with T3 Code; Zed and JetBrains were not tried.

## Agent methods

| Method | Notes |
| --- | --- |
| `initialize` | Advertises `loadSession: false`, `promptCapabilities.embeddedContext: true` (no image or audio), `mcpCapabilities` all false, and `sessionCapabilities` `close`, `delete` and `resume`. `authMethods` is empty: the model key comes from local configuration. |
| `session/new` | `cwd` must be an absolute path (`-32602` otherwise). Returns `sessionId`, `modes` (scan modes), `configOptions` and, as an extension, `models`. The client's `mcpServers` are accepted but not forwarded: Strix loads its own MCP configuration. If the workspace already has Strix runs, the session adopts the newest and says so in a message. |
| `session/resume` | Rebuilds a session from its state file after a client restart. An open session cannot be re-bound to another `cwd` (`-32602`). A state file from a different directory is not applied: the session starts clean in the requested `cwd` (unreleased). |
| `session/prompt` | See [Prompts](#prompts). Answers `stopReason: end_turn`, or `cancelled` after `session/cancel`. |
| `session/cancel` | Notification. Sends SIGTERM to the running worker and refuses any pending permission request. |
| `session/set_mode` | `modeId` is a scan mode: `deep`, `standard` or `quick`. Emits `current_mode_update`. |
| `session/set_config_option` | Options `model`, `reasoning_effort`, `scan_mode`, `scope_mode`. Emits `config_option_update`. |
| `session/close`, `session/delete` | Both send SIGTERM to the worker, forget the session and remove its state file, so it cannot be resumed afterwards. |

Unknown methods get `-32601 Method not found`. Not implemented: `authenticate`,
`session/load`, `session/list`, `session/fork`, `$/cancel_request` and the
client-side `fs/*` and `terminal/*` methods, which the adapter never calls.

### Extensions outside ACP v1

- `session/set_model` (`{sessionId, modelId}`) and the `models` field in the
  `session/new` response come from an earlier unstable ACP draft and are not in
  ACP v1 as of `schema-v1.39.0`. They stay for clients that still use them. The
  standard way to pick a model is the `model` config option.
- `mcpCapabilities.acp: false` is advertised; `acp` exists only in the unstable
  schema.

## Client methods the adapter calls

| Method | When |
| --- | --- |
| `session/update` | Notifications: `agent_message_chunk` (status, findings, summaries), `agent_thought_chunk` (Strix reasoning and raw worker output), `tool_call` / `tool_call_update` (Strix tools, `kind: execute`), `available_commands_update`, `current_mode_update`, `config_option_update`. |
| `session/request_permission` | Only with `STRIX_ACP_AUTHORIZATION=ask` (unreleased): once per target that is not already authorized, with options `allow-once` (`allow_once`) and `reject-once` (`reject_once`). Anything but `selected` + `allow-once` (a reject, a `cancelled` outcome, an error, or no answer within 600 s) refuses the prompt. |

## Prompts

The text of `text` blocks is read after removing client scaffolding: content
inside `<user_request>` tags if present, otherwise the text without known
context blocks. `resource` blocks add their text as context, and `file://`
resource links are staged into the sandbox workspace as files.

| Leading command | Effect |
| --- | --- |
| `/scan`, `/quick`, `/standard`, `/deep` `<target> [instructions]` | Fresh run in that mode |
| `/new <target> [instructions]` | Fresh run; a target is required |
| `/resume [run\|path] [instruction]` | Continue a run under this workspace's `strix_runs/` |
| `/runs` | List the workspace's runs |
| `/preflight [model]` | Check the model connection |
| anything else | Fresh run if it names a target on a new site, otherwise continue the session's run |

Target detection takes URLs, `git@` remotes, IP addresses, host names with a
known top-level domain, directories and OpenAPI/Postman specs. Other local
files are context, not targets.

## Authorization

Before Docker is probed or a worker starts, every target the prompt would test
must be authorized (unreleased):

- a fresh run: its targets;
- a resumed run: the targets recorded in its `run.json`, plus every target the
  prompt names, including other hosts on the run's own site.

A target is authorized when it is inside the session's `cwd` (a local white-box
review), or matches the operator's targets file (see the README), or, in `ask`
mode, the user allows it through `session/request_permission`. Otherwise the
adapter answers with a message that names the refused targets and the file to
add them to, and ends the turn with `end_turn`. Nothing else happens.

## Session state

Each session's state is a JSON file in `$STRIX_ACP_STATE` (default
`$XDG_STATE_HOME/strix-acp/sessions`), mode 0600 in a 0700 directory. It holds
`cwd`, model and mode choices and the last run's name, directory and targets.
It holds no keys. Session ids must match `[A-Za-z0-9._-]{8,128}` before they are
used as file names.

## Worker protocol (internal)

The adapter runs `worker.py` under Strix's Python and reads one JSON object per
line from its stdout. The model key is passed in the worker's environment
(`STRIX_ACP_API_KEY`), never in argv. Events:

| `kind` | Fields | Becomes |
| --- | --- | --- |
| `started` | `run_name`, `run_dir`, `targets`, `model`, `scan_mode`, `resume` | message; updates the session's last run |
| `thought` | `text` | `agent_thought_chunk` |
| `tool_start` / `tool_end` | `call_id`, `name`, `args` / `output` | `tool_call` / `tool_call_update` |
| `vuln` / `vuln_deleted` | `id`, `severity`, `title`, `endpoint`, `target`, `updated` | finding line in a message |
| `error` | `message` | redacted message |
| `preflight_result` | `ok`, `model`, `error` | preflight answer |
| `finished` | `run_name`, `run_dir`, `findings`, `final_result` | completion summary |

Lines that are not JSON are forwarded, redacted, as thoughts. A worker that
exits non-zero without an `error` event has the last 40 lines of its stderr,
redacted, shown to the client.
