"""Native, dependency-free GitHub HTTPS clone flow (no local browser bridge).

Only canonical ``https://github.com/<owner>/<repo>`` URLs are accepted.  Git
runs through the shared Job Object runner with a hard timeout and cooperative
cancel event, with symlinks/hooks/file-transport disabled.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from . import platform_support

_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
_MAX_URL_LENGTH = 300
MAX_FILES = 20000
MAX_BYTES = 1024 * 1024 * 1024
CLONE_TIMEOUT_SEC = 120


class GithubUrlError(ValueError):
    """Rejected GitHub URL (unsafe scheme/host/shape)."""


class GithubFetchCancelled(RuntimeError):
    """GitHub clone was cancelled by the user."""


class GithubFetchError(RuntimeError):
    """GitHub clone failed or violated workspace limits."""


@dataclass(frozen=True)
class GithubRepo:
    owner: str
    name: str
    canonical: str
    url: str

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.name}"


def parse_github_url(value: object) -> GithubRepo:
    """Validate and canonicalise an HTTPS GitHub repository URL.

    Rejects file/ssh/http schemes, credentials, ports, query/fragment, extra
    path segments, whitespace/control characters, traversal, and option-like
    repository segments.
    """
    if not isinstance(value, str):
        raise GithubUrlError("GitHub repository URL must be a string")
    raw = value
    if not raw or len(raw) > _MAX_URL_LENGTH:
        raise GithubUrlError("GitHub repository URL is missing or too long")
    if any(ord(ch) < 33 or ord(ch) == 127 or ch == "\\" for ch in raw):
        raise GithubUrlError("GitHub repository URL contains unsafe characters")
    if "?" in raw or "#" in raw:
        raise GithubUrlError("GitHub repository URL must not contain a query or fragment")
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise GithubUrlError("Malformed GitHub repository URL") from exc
    if parsed.scheme != "https":
        raise GithubUrlError("Only https://github.com/<owner>/<repo> URLs are accepted")
    if parsed.username is not None or parsed.password is not None or parsed.port is not None:
        raise GithubUrlError("Credentials or ports are not allowed in GitHub repository URLs")
    if parsed.netloc.lower() != "github.com" or (parsed.hostname or "").lower() != "github.com":
        raise GithubUrlError("Only github.com repository URLs are accepted")
    path = parsed.path
    if not path.startswith("/"):
        raise GithubUrlError("GitHub repository URL path is invalid")
    parts = path.split("/")
    # Accept /owner/repo and /owner/repo/ exactly.
    if len(parts) == 4 and parts[3] == "":
        parts = parts[:3]
    if len(parts) != 3 or parts[0] != "":
        raise GithubUrlError("GitHub repository URL must contain exactly owner and repository")
    owner, repo = parts[1], parts[2]
    if repo.endswith(".git"):
        repo = repo[:-4]
    for label, segment in (("owner", owner), ("repository", repo)):
        if not segment or segment in {".", ".."} or segment.startswith("-"):
            raise GithubUrlError(f"Invalid GitHub {label}")
        if not _SEGMENT.fullmatch(segment):
            raise GithubUrlError(f"Invalid GitHub {label}")
    if repo in {".", ".."}:
        raise GithubUrlError("Invalid GitHub repository")
    canonical = f"https://github.com/{owner}/{repo}"
    return GithubRepo(owner=owner, name=repo, canonical=canonical, url=canonical + ".git")


def workspace_name(repo: GithubRepo) -> str:
    digest = hashlib.sha256(repo.canonical.encode("utf-8")).hexdigest()[:12]
    return f"gh-{digest}"


def workspace_path(repo: GithubRepo, workspaces_root: Path) -> Path:
    return Path(workspaces_root) / workspace_name(repo)


def _rmtree(path: Path) -> None:
    def onerror(func, target, _exc):
        try:
            os.chmod(target, stat.S_IWRITE)
            func(target)
        except OSError:
            pass
    if path.exists() or path.is_symlink():
        shutil.rmtree(path, onerror=onerror)


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "echo",
        "SSH_ASKPASS": "echo",
        "GCM_INTERACTIVE": "never",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_HTTP_LOW_SPEED_LIMIT": "1000",
        "GIT_HTTP_LOW_SPEED_TIME": "30",
        "GIT_ALLOW_PROTOCOL": "https",
    })
    return env


def _git_safe_config() -> list[str]:
    hooks = "NUL" if platform_support.IS_WINDOWS else "/dev/null"
    return [
        "-c", "core.symlinks=false",
        "-c", f"core.hooksPath={hooks}",
        "-c", "protocol.file.allow=never",
        "-c", "protocol.ext.allow=never",
        "-c", "protocol.ssh.allow=never",
        "-c", "protocol.http.allow=never",
        "-c", "submodule.recurse=false",
        "-c", "credential.helper=",
    ]


def _count_tree(root: Path) -> tuple[int, int]:
    files = 0
    total = 0
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".git" and not platform_support.is_link_like(Path(directory) / d)]
        for name in names:
            p = Path(directory) / name
            if platform_support.is_link_like(p):
                continue
            try:
                total += p.stat().st_size
            except OSError:
                continue
            files += 1
            if files > MAX_FILES or total > MAX_BYTES:
                break
        if files > MAX_FILES or total > MAX_BYTES:
            break
    return files, total


def clone_github_repo(
    repo: GithubRepo,
    workspaces_root: Path,
    *,
    cancel_event: threading.Event | None = None,
    timeout_sec: int = CLONE_TIMEOUT_SEC,
) -> dict:
    """Clone a validated GitHub repo with the shared Job Object run_cmd runner."""
    from .adapters.base import run_cmd  # local import avoids import cycles

    git = shutil.which("git")
    if not git:
        raise GithubFetchError("Git executable not found")
    root = Path(workspaces_root)
    root.mkdir(parents=True, exist_ok=True)
    dest = workspace_path(repo, root)
    if dest.parent.resolve() != root.resolve():
        raise GithubFetchError("Workspace path escaped the workspaces directory")
    _rmtree(dest)
    env = _git_env()
    cmd = [git, *_git_safe_config(), "clone", "--depth", "1", "--single-branch", "--no-tags", "--", repo.url, str(dest)]
    rc, _out, err, cancelled = run_cmd(cmd, timeout_sec=timeout_sec, env=env, cancel_event=cancel_event, cwd=str(root))
    if cancelled:
        _rmtree(dest)
        raise GithubFetchCancelled("GitHub clone cancelled")
    if rc == -2:
        _rmtree(dest)
        raise GithubFetchError(f"GitHub clone timed out after {timeout_sec}s")
    if rc != 0 or not dest.is_dir():
        _rmtree(dest)
        detail = (err or _out or "git clone failed").strip().splitlines()
        message = detail[-1] if detail else "git clone failed"
        raise GithubFetchError(f"GitHub clone failed: {message[:250]}")
    rc2, out2, err2, cancelled2 = run_cmd(
        [git, *_git_safe_config(), "-C", str(dest), "rev-parse", "HEAD"],
        timeout_sec=20, env=env, cancel_event=cancel_event, cwd=str(root),
    )
    if cancelled2:
        _rmtree(dest)
        raise GithubFetchCancelled("GitHub clone cancelled")
    commit = out2.strip().splitlines()[-1] if rc2 == 0 and out2.strip() else ""
    if not commit:
        _rmtree(dest)
        raise GithubFetchError("Cloned repository commit could not be verified")
    files, total = _count_tree(dest)
    if files > MAX_FILES or total > MAX_BYTES:
        _rmtree(dest)
        raise GithubFetchError("Repository exceeds workspace file or size limits")
    # Marker used by project identity for GitHub workspaces (no symlinks).
    marker = dest / ".repo_name"
    if marker.exists() and platform_support.is_link_like(marker):
        _rmtree(dest)
        raise GithubFetchError("Repository marker path is unsafe")
    marker.write_text(repo.slug + "\n", encoding="utf-8")
    return {"workspace": str(dest), "files": files, "bytes": total, "commit": commit, "repo": repo.slug}
