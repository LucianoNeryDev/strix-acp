# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- The model API key was passed to the worker as `--api-key` on its command
  line, readable by any local user through `ps` while a scan ran, although the
  README said it travelled in the environment. It now goes through the
  worker's environment only.
- Worker stderr, worker error messages and preflight errors are redacted before
  they are shown to the client, and JSON-RPC internal errors no longer carry a
  Python traceback.
- Scan targets need explicit authorization. A prompt whose targets are not in
  the operator's targets file (`$XDG_CONFIG_HOME/strix-acp/targets`, or
  `STRIX_ACP_TARGETS`) or inside the session's workspace is refused before
  Docker or the model is touched. Previously any host-like word in a prompt
  started a live scan of that host. Resumed runs are checked against their
  recorded targets and every target the follow-up names, so a follow-up can no
  longer add a site, or a subdomain of the run's site, to a run's scope
  without authorization. `STRIX_ACP_AUTHORIZATION=ask` additionally offers the
  client's `session/request_permission` dialog for unlisted targets.
  **Breaking:** list your targets before upgrading.
- Sessions are confined to their workspace. `/resume` with a path or a name
  containing `..` could continue, and write into, a run in any directory; it
  now resolves only runs under the session's `strix_runs/`. A session reopened
  with `session/resume` in a different directory no longer carries the old
  workspace's run and targets, and an open session cannot be re-bound to
  another directory.

### Fixed

- A forked or new thread in a workspace that already has runs inherits the
  newest run, targets included, so its prompts continue that run's state
  instead of rescanning from zero into a second `strix_runs/` directory.
- Continuity is matched by site rather than by exact target string: a subdomain,
  a URL with a path, a host:port or a `www.` variant of the run's target
  continues the run. A prompt that names the run's site and a different site
  continues the run and passes the new host to the agent as added scope.
- `/scan`, `/quick`, `/standard` and `/deep` again force a fresh run on the same
  target, as documented, instead of being read as a continuation.
- A local file was turned into a scan target, which Strix rejects with `Path
  exists but is not a directory` before the scan starts. Existing non-spec files
  are now context, and an explicit `-t` on one returns an actionable error.
- A `docker info` probe that times out or cannot be executed is reported as a
  message instead of failing the prompt with an internal error. The probe now
  allows 30 seconds, and `STRIX_DOCKER_PROBE_TIMEOUT` overrides it.
- A JSON line that is not an object (for example a batch array) gets
  `-32600 Invalid request` instead of being ignored.
- `session/new` and `session/resume` reject a missing or relative `cwd` with
  `-32602 Invalid params`, as ACP requires an absolute path, instead of
  resolving it against the adapter's own working directory.

### Added

- `docs/PROTOCOL.md`: the ACP methods, capabilities, extensions, error codes and
  worker events, and a conformance test that validates the session lifecycle
  against the ACP v1 JSON Schema (release `schema-v1.39.0`).
- `sessionCapabilities.close` is advertised; `session/close` was already
  handled.
- Forgejo Actions workflow that runs the test suite on Python 3.11 and 3.13 and
  builds the wheel.
- Tests for adapter behaviours that were only covered in the original harness.
- Files attached to a prompt are staged in the sandbox workspace with
  `--workspace-file` and named in the instruction, on a fresh run and on a
  resume.

## [1.9.0] - 2026-11-19

First release: an [Agent Client Protocol](https://agentclientprotocol.com) server
for [Strix](https://github.com/usestrix/strix), so ACP editors can run a scan,
continue it and read findings as they land.

### Added

- Single JSON-RPC process over stdio with no dependencies of its own; everything
  that touches a target runs inside Strix's Docker sandbox.
- Prompt handling: a bare target URL starts a fresh scan, `/scan`, `/quick`,
  `/standard` and `/deep` start a scan in that mode, `/new` forces a fresh run,
  and a prompt with no target continues the session's current run.
- `/resume` continues a named run, a run directory or the workspace's newest run,
  keeping its name, authorized targets and findings; new findings are added to
  the same report.
- Continuation delivered into the root agent's SDK session before the scan
  starts, so a headless resume sees the new prompt.
- `/runs` to list the runs under the workspace with finding counts, and
  `/preflight [model]` to check model connectivity before a long scan.
- Per-session state files (mode 0600) so a client that restarts can reopen a
  thread with `session/resume` and keep working on the same run.
- Model picker, reasoning effort, scan mode and scope mode exposed as ACP config
  options, with an OpenCode Go and OpenRouter model catalog.
- Configuration through `STRIX_PYTHON`, `STRIX_BIN`, `STRIX_ACP_STATE`,
  `STRIX_OPENCODE_GO_ENV` and `STRIX_OPENROUTER_ENV`; API keys are passed to the
  worker through its environment, never through argv.
- `strix-acp --version`, and a test suite built on a fake Strix interpreter that
  needs no Docker, model or network.
