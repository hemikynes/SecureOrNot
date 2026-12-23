"""Presentation and comparison identity without changing persisted scan records."""
from pathlib import Path
from urllib.parse import urlsplit
import re
from . import platform_support

_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_UPLOAD = re.compile(r"upload-scan-[0-9]{14}-[0-9a-f]{6}")
_GH = re.compile(r"gh-[0-9a-f]{12}(?:-[0-9a-f]{12})?")

def repo_slug(value):
    value = (value or "").strip().rstrip("/")
    if value.startswith("git@github.com:"):
        value = value.split(":", 1)[1]
    elif "://" in value:
        try:
            parsed = urlsplit(value)
            if parsed.hostname != "github.com":
                return ""
            value = parsed.path.strip("/")
        except ValueError:
            return ""
    value = value.removesuffix(".git")
    return value if _REPO.fullmatch(value) and all(p not in (".", "..") for p in value.split("/")) else ""

def workspace_kind(workspace):
    path = Path(workspace or "")
    if path.parent.name != "workspaces":
        return ""
    if _GH.fullmatch(path.name):
        return "github"
    if _UPLOAD.fullmatch(path.name):
        return "upload"
    return ""

def marker_slug(workspace):
    if workspace_kind(workspace) != "github":
        return ""
    marker = Path(workspace) / ".repo_name"
    try:
        if marker.is_file() and not platform_support.is_link_like(marker) and marker.stat().st_size <= 512:
            return repo_slug(marker.read_text(encoding="utf-8"))
    except (OSError, UnicodeError):
        pass
    return ""

def uploaded_name(workspace):
    if workspace_kind(workspace) != "upload":
        return ""
    try:
        entries = list(Path(workspace).iterdir())
        if len(entries) == 1 and entries[0].is_dir() and not platform_support.is_link_like(entries[0]):
            return entries[0].name
    except OSError:
        pass
    return ""

def github_name(scan):
    source = scan.get("project_source") or ""
    workspace = scan.get("workspace_path") or ""
    if "github.com/" in source or source.startswith("git@github.com:"):
        return repo_slug(source)
    if workspace_kind(workspace) == "github":
        return repo_slug(source) or marker_slug(workspace)
    return ""

def scan_name(scan):
    source = scan.get("project_source") or ""
    workspace = scan.get("workspace_path") or ""
    if github := github_name(scan):
        return github
    if workspace_kind(workspace) == "upload":
        # Current records retain the validated uploaded root; older records use the workspace path.
        if source and "/" not in source and "\\" not in source and not _UPLOAD.fullmatch(source):
            return source
        if name := uploaded_name(workspace):
            return name
    return source.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or ""

def project_key(scan):
    workspace = scan.get("workspace_path") or ""
    source = scan.get("project_source") or ""
    if github := github_name(scan):
        return ("github", github.casefold())
    kind = workspace_kind(workspace)
    if kind == "github":
        return ("github-workspace", workspace)
    if kind == "upload":
        name = scan_name(scan)
        return ("upload", name.casefold()) if name and not _UPLOAD.fullmatch(name) else ("upload-workspace", workspace)
    return ("local", workspace or source)

def uploaded_tree_digest(workspace):
    """Match browser uploads only on exact directory contents, not just name."""
    import hashlib
    import stat
    root = Path(workspace or "")
    if workspace_kind(workspace) != "upload" or not root.is_dir() or platform_support.is_link_like(root):
        return None
    h = hashlib.sha256()
    try:
        files = []
        for path in root.rglob("*"):
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                files.append(path)
                if len(files) > 20000:
                    return None
            elif not stat.S_ISDIR(mode):
                return None
        if not files:
            return None
        total = 0
        for path in sorted(files):
            rel = path.relative_to(root).as_posix().encode("utf-8")
            h.update(len(rel).to_bytes(4, "big") + rel)
            content = hashlib.sha256()
            with path.open("rb") as handle:
                while part := handle.read(1024 ** 2):
                    total += len(part)
                    if total > 2 * 1024 ** 3:
                        return None
                    content.update(part)
            h.update(content.digest())
        return h.hexdigest()
    except (OSError, UnicodeError):
        return None


def rescan_source(scan):
    if github := github_name(scan):
        return "https://github.com/" + github
    return scan.get("workspace_path") or scan.get("project_source") or ""

def finding_key(finding, scan):
    # Preserve the existing logical fingerprint fields, normalizing only the
    # per-run workspace prefix. Works with historical rows without DB migration.
    path = (finding.get("file_path") or "").replace("\\", "/")
    root = (scan.get("workspace_path") or "").replace("\\", "/").rstrip("/")
    if root and path.startswith(root + "/"):
        path = path[len(root)+1:]
    if path.startswith("./"):
        path = path[2:]
    return (finding.get("cwe") or finding.get("rule_id"), path,
            finding.get("line") or 0, finding.get("url") or "")
