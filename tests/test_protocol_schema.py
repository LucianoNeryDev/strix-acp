"""Every message strix-acp exchanges validates against the ACP v1 JSON Schema.

The schema subset in tests/fixtures/acp-schema/ comes from the ACP repository
(release schema-v1.39.0, protocolVersion 1). The test drives a real server
process with a fake Strix interpreter through initialize, session setup, a scan
with streamed tool calls and findings, a permission request, resume and close,
and validates both directions: the requests the test sends (so the test speaks
the protocol) and every response and notification the server sends back.

Needs the ``jsonschema`` package; skipped without it:
``uv run --no-project --with jsonschema python -m unittest tests.test_protocol_schema``
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import jsonschema
except ImportError:  # pragma: no cover - exercised only without the optional dependency
    jsonschema = None

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "acp-schema" / "schema-v1.json").read_text())

# Response type per method. session/set_model is not part of ACP v1 (see docs/PROTOCOL.md).
RESPONSES = {
    "initialize": "InitializeResponse",
    "session/new": "NewSessionResponse",
    "session/resume": "ResumeSessionResponse",
    "session/set_mode": "SetSessionModeResponse",
    "session/set_config_option": "SetSessionConfigOptionResponse",
    "session/prompt": "PromptResponse",
    "session/close": "CloseSessionResponse",
    "session/delete": "DeleteSessionResponse",
}
REQUESTS = {
    "initialize": "InitializeRequest",
    "session/new": "NewSessionRequest",
    "session/resume": "ResumeSessionRequest",
    "session/set_mode": "SetSessionModeRequest",
    "session/set_config_option": "SetSessionConfigOptionRequest",
    "session/prompt": "PromptRequest",
    "session/close": "CloseSessionRequest",
    "session/delete": "DeleteSessionRequest",
    "session/cancel": "CancelNotification",
}

WORKER = """#!/usr/bin/env python3
import json, os, sys
def emit(**ev):
    print(json.dumps(ev), flush=True)
if "scan" in sys.argv:
    emit(kind="started", run_name="demo_ab12", run_dir=os.environ["RUN_DIR"], targets=["demo.example"],
         model="opencode_go/glm-5.3", scan_mode="quick", resume="--resume" in sys.argv)
    emit(kind="thought", text="Mapping the login form.")
    emit(kind="tool_start", call_id="c1", name="browser", args={"url": "https://demo.example/login"})
    emit(kind="tool_end", call_id="c1", output="200 OK")
    emit(kind="vuln", id="v1", severity="high", title="SQL injection in login", endpoint="/login")
    print("plain worker output line", flush=True)
    emit(kind="finished", run_name="demo_ab12", run_dir=os.environ["RUN_DIR"], findings=1, final_result="done")
else:
    emit(kind="preflight_result", ok=True, model="opencode_go/glm-5.3")
"""


@unittest.skipIf(jsonschema is None, "jsonschema not installed")
class ProtocolSchemaTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        home = Path(self._tmp.name)
        self.work = home / "work"
        run_dir = self.work / "strix_runs" / "demo_ab12"
        run_dir.mkdir(parents=True)
        (run_dir / "run.json").write_text(json.dumps({"targets_info": [{"original": "demo.example"}]}))
        worker = home / "fake-strix-python"
        worker.write_text(WORKER)
        worker.chmod(0o755)
        docker = home / "docker"
        docker.write_text("#!/bin/sh\nexit 0\n")
        docker.chmod(0o755)
        (home / "targets").write_text("demo.example\n")
        (home / "targets").chmod(0o600)
        (home / "secret.env").write_text('OPENCODE_GO_API_KEY="test-key"\n')
        env = {
            **os.environ,
            "HOME": str(home),
            "PATH": str(home) + os.pathsep + os.environ["PATH"],
            "PYTHONPATH": str(ROOT / "src"),
            "STRIX_PYTHON": str(worker),
            "STRIX_ACP_STATE": str(home / "state"),
            "STRIX_ACP_TARGETS": str(home / "targets"),
            "STRIX_ACP_AUTHORIZATION": "ask",
            "STRIX_OPENCODE_GO_ENV": str(home / "secret.env"),
            "RUN_DIR": str(run_dir),
        }
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "strix_acp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, text=True, bufsize=1,
        )
        self.checked: list[str] = []
        self.updates: set[str] = set()
        self.next_id = 0

    def tearDown(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()
        self._tmp.cleanup()

    def validate(self, type_name, instance, where):
        validator = jsonschema.Draft202012Validator({"$defs": SCHEMA["$defs"], "$ref": f"#/$defs/{type_name}"})
        errors = [f"{list(e.path)}: {e.message[:200]}" for e in validator.iter_errors(instance)]
        self.assertEqual(errors, [], f"{where} is not a valid {type_name}")
        self.checked.append(type_name)

    def call(self, method, params, on_permission=None):
        """Send one request (validated), answer permission requests, validate everything received."""
        self.validate(REQUESTS[method], params, f"request {method}")
        self.next_id += 1
        req_id = self.next_id
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            self.assertTrue(line, "server closed stdout")
            msg = json.loads(line)
            self.assertEqual(msg.get("jsonrpc"), "2.0")
            if msg.get("method") == "session/update":
                self.assertNotIn("id", msg)
                self.validate("SessionNotification", msg["params"], "session/update")
                self.updates.add(msg["params"]["update"]["sessionUpdate"])
            elif msg.get("method") == "session/request_permission":
                self.validate("RequestPermissionRequest", msg["params"], "session/request_permission")
                result = {"outcome": {"outcome": "selected", "optionId": on_permission or "reject-once"}}
                self.validate("RequestPermissionResponse", result, "permission response")
                self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
                self.proc.stdin.flush()
            elif msg.get("id") == req_id:
                if "error" in msg:
                    return msg
                self.validate(RESPONSES[method], msg["result"], f"response to {method}")
                return msg
            else:
                self.fail(f"unexpected message {msg}")

    def test_session_lifecycle_matches_the_schema(self):
        init = self.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})["result"]
        self.assertEqual(init["protocolVersion"], 1)
        self.assertEqual(set(init["agentCapabilities"]["sessionCapabilities"]), {"close", "delete", "resume"})
        session = self.call("session/new", {"cwd": str(self.work), "mcpServers": []})["result"]
        sid = session["sessionId"]
        self.call("session/set_mode", {"sessionId": sid, "modeId": "quick"})
        option = session["configOptions"][0]
        self.call("session/set_config_option", {"sessionId": sid, "configId": option["id"], "value": option["currentValue"]})
        self.call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "/runs"}]})
        # An unlisted target triggers a permission request; rejecting it refuses the prompt.
        refused = self.call(
            "session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": "/scan other.example.org"}]}
        )
        self.assertEqual(refused["result"]["stopReason"], "end_turn")
        # A listed target streams tool calls, thoughts and findings.
        done = self.call(
            "session/prompt",
            {
                "sessionId": sid,
                "prompt": [
                    {"type": "text", "text": "continue on https://demo.example/login"},
                    {"type": "resource_link", "uri": f"file://{self.work}/notes.txt", "name": "notes.txt"},
                ],
            },
        )
        self.assertEqual(done["result"]["stopReason"], "end_turn")
        self.call("session/resume", {"sessionId": sid, "cwd": str(self.work), "mcpServers": []})
        self.call("session/close", {"sessionId": sid})
        unknown = self.call_raw("does/not_exist")
        self.assertEqual(unknown["error"]["code"], -32601)
        self.proc.stdin.write("[1, 2]\n")
        self.proc.stdin.flush()
        invalid = json.loads(self.proc.stdout.readline())
        self.assertEqual((invalid["id"], invalid["error"]["code"]), (None, -32600))
        for name in ("InitializeResponse", "NewSessionResponse", "PromptResponse", "RequestPermissionRequest",
                     "SessionNotification", "ResumeSessionResponse", "CloseSessionResponse"):
            self.assertIn(name, self.checked)
        for kind in ("agent_message_chunk", "agent_thought_chunk", "tool_call", "tool_call_update",
                     "available_commands_update"):
            self.assertIn(kind, self.updates)

    def call_raw(self, method):
        self.next_id += 1
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": {}}) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())


if __name__ == "__main__":
    unittest.main()
