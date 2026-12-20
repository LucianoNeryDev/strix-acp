"""Explicit authorization of scan targets.

Strix attacks whatever it is pointed at, so the adapter never starts or resumes a
run unless every target is authorized: listed in the operator's target file, or
inside the session's own workspace directory (a local white-box review), or, in
``ask`` mode, approved by the user through the client's permission prompt.

The target file lives outside the workspace on purpose: a cloned repository must
not be able to authorize targets for itself.
"""

from __future__ import annotations

import ipaddress
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

MODES = ("allowlist", "ask")

TARGETS_FILE_HELP = """\
# Targets strix-acp may test. One per line; text after # is a comment.
#   example.com              that host only (any scheme, port and path)
#   *.example.com            its subdomains, not example.com itself
#   192.0.2.10               one IP address
#   192.0.2.0/24             every address in a network
#   https://github.com/org/repo   a repository or URL prefix
#   /home/me/src/app         a local directory and everything below it
# Host names are never resolved: list a host by name to scan it by name.
"""


def targets_file() -> Path:
    """Where the operator's authorized targets are listed."""
    explicit = os.environ.get("STRIX_ACP_TARGETS", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    config_home = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return config_home / "strix-acp" / "targets"


def authorization_mode() -> str:
    """``allowlist`` (default): only listed targets. ``ask``: also ask the client per target."""
    mode = os.environ.get("STRIX_ACP_AUTHORIZATION", "allowlist").strip().lower()
    return mode if mode in MODES else "allowlist"


def _host_of(target: str) -> str | None:
    # Imported lazily: server imports this module.
    from .server import target_host

    return target_host(target)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _local_path(target: str, workspace: str) -> Path | None:
    """The resolved local path a target names, or None for a network target."""
    raw = target.strip()
    if "://" in raw or raw.startswith("git@"):
        return None
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        if not raw.startswith((".", "~")) and not (Path(workspace) / candidate).exists():
            return None
        candidate = Path(workspace) / candidate
    try:
        return candidate.resolve()
    except OSError:
        return None


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


@dataclass
class TargetAllowlist:
    hosts: set[str] = field(default_factory=set)
    subdomains_of: set[str] = field(default_factory=set)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    prefixes: list[str] = field(default_factory=list)
    paths: list[Path] = field(default_factory=list)
    source: Path | None = None
    problem: str | None = None

    @classmethod
    def parse(cls, text: str, source: Path | None = None) -> TargetAllowlist:
        allow = cls(source=source)
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if "://" in line or line.startswith("git@"):
                allow.prefixes.append(line.rstrip("/"))
            elif line.startswith(("/", "~")):
                allow.paths.append(Path(line).expanduser().resolve())
            elif line.startswith("*."):
                allow.subdomains_of.add(line[2:].lower().strip("."))
            elif "/" in line:
                try:
                    allow.networks.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue
            else:
                allow.hosts.add(line.lower().strip("[]").strip("."))
        return allow

    @classmethod
    def load(cls, path: Path | None = None) -> TargetAllowlist:
        """Read the targets file. A file others can write is ignored, not trusted."""
        path = path or targets_file()
        try:
            info = path.stat()
        except FileNotFoundError:
            return cls(source=path)
        except OSError as exc:
            return cls(source=path, problem=f"cannot read `{path}`: {exc.strerror}")
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return cls(
                source=path,
                problem=f"`{path}` is ignored because another user could edit it: "
                "it must belong to you and not be writable by group or others (`chmod 600`).",
            )
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return cls(source=path, problem=f"cannot read `{path}`: {exc}")
        return cls.parse(text, source=path)

    def permits(self, target: str, workspace: str) -> bool:
        """Whether ``target`` is authorized for a session rooted at ``workspace``."""
        local = _local_path(target, workspace)
        if local is not None:
            try:
                root = Path(workspace).expanduser().resolve()
            except OSError:
                root = None
            if root is not None and _within(local, root):
                return True
            return any(_within(local, allowed) for allowed in self.paths)

        raw = target.strip().rstrip("/")
        for prefix in self.prefixes:
            if raw == prefix or (raw.startswith(prefix) and raw[len(prefix)] in "/?#.:"):
                return True

        host = _host_of(target)
        if not host:
            return False
        if _is_ip(host):
            address = ipaddress.ip_address(host)
            return host in self.hosts or any(address in network for network in self.networks)
        if host in self.hosts:
            return True
        return any(host.endswith("." + parent) for parent in self.subdomains_of)


def refusal_message(unauthorized: list[str], allow: TargetAllowlist, mode: str) -> str:
    """What the user sees when a prompt names targets that are not authorized."""
    listed = ", ".join(f"`{t}`" for t in unauthorized)
    lines = [f"Not authorized to test {listed}. Nothing was started."]
    if allow.problem:
        lines += ["", allow.problem]
    lines += [
        "",
        "Strix only tests targets you own or have written permission to test. Add each "
        f"authorized target to `{allow.source or targets_file()}`, one per line, then send the "
        "prompt again:",
        "",
        "```",
        *sorted({_suggested_entry(t) for t in unauthorized}),
        "```",
    ]
    if mode == "ask":
        lines += ["", "The permission request for this target was declined or not answered."]
    return "\n".join(lines)


def _suggested_entry(target: str) -> str:
    if "://" in target and _host_of(target) in ("github.com", "gitlab.com", "codeberg.org", "bitbucket.org"):
        return target.rstrip("/")
    return _host_of(target) or target
