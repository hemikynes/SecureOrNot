from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

from .models import ProjectProfile
from . import platform_support

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".shannon", "dist", "build"}


def is_github_url(source: str) -> bool:
    from .github_native import GithubUrlError, parse_github_url

    try:
        parse_github_url(source)
    except GithubUrlError:
        return False
    return True


def prepare_workspace(source: str, workspaces_root: Path) -> Path:
    workspaces_root.mkdir(parents=True, exist_ok=True)
    if is_github_url(source):
        from .github_native import clone_github_repo, parse_github_url

        result = clone_github_repo(parse_github_url(source), workspaces_root)
        return Path(result["workspace"])

    import os

    expanded = Path(source).expanduser()
    try:
        logical = os.path.abspath(str(expanded))
    except (OSError, ValueError) as exc:
        raise FileNotFoundError(f"Local project directory not found: {source}") from exc
    probe = Path(platform_support.to_long_path(logical))
    try:
        exists = probe.exists() and probe.is_dir()
    except OSError:
        exists = False
    if not exists:
        raise FileNotFoundError(f"Local project directory not found: {source}")
    # Preserve resolve() semantics for ordinary paths; leave very long paths
    # unresolved so Windows MAX_PATH does not break valid >=260 character targets.
    if len(logical) < 240:
        try:
            return Path(logical).resolve()
        except OSError:
            pass
    return Path(logical)


def detect_project(
    source: str,
    workspace_path: Path,
    target_url: str | None = None,
    enable_optional: bool = False,
) -> ProjectProfile:
    from .registry import choose_tools
    import os
    languages:set[str]=set()
    frameworks:set[str]=set()
    has_docker=False;has_lockfiles=False
    ext={".py":"python",".js":"javascript",".jsx":"javascript",".mjs":"javascript",".cjs":"javascript",".ts":"typescript",".tsx":"typescript",".go":"go",".java":"java",".kt":"kotlin",".kts":"kotlin",".cs":"csharp",".vb":"vbnet",".php":"php",".rb":"ruby",".rs":"rust",".c":"c",".h":"c",".cpp":"cpp",".cc":"cpp",".cxx":"cpp",".hpp":"cpp",".sh":"shell",".tf":"terraform",".tfvars":"terraform",".swift":"swift",".dart":"dart",".lua":"lua",".pl":"perl"}
    for directory,dirs,files in os.walk(platform_support.to_long_path(workspace_path),followlinks=False):
        dirs[:]=[d for d in dirs if d not in SKIP_DIRS and not platform_support.is_link_like(Path(directory)/d)]
        for file in files:
            p=Path(directory)/file
            if platform_support.is_link_like(p):continue
            name=file.lower();suf=p.suffix.lower()
            if suf in ext:languages.add(ext[suf])
            elif not suf:
                try:
                    with p.open("rb") as f:line=f.readline(200).lower()
                    if line.startswith(b"#!") and any(x in line for x in (b"bash",b"/sh",b" sh",b"ksh",b"zsh",b"dash")):languages.add("shell")
                except OSError:pass
            if name=="manage.py":frameworks.add("django")
            if name in {"dockerfile","containerfile","compose.yml","compose.yaml","docker-compose.yml","docker-compose.yaml"} or name.startswith("dockerfile."):
                has_docker=True;languages.add("dockerfile")
            if name in {"package.json","package-lock.json","yarn.lock","pnpm-lock.yaml","requirements.txt","pyproject.toml","uv.lock","poetry.lock","pipfile.lock","go.mod","go.sum","cargo.lock","composer.lock","gemfile.lock","pom.xml","build.gradle","build.gradle.kts","packages.lock.json","nuget.config"} or suf in {".csproj",".fsproj"}:
                has_lockfiles=True
                try:
                    if p.stat().st_size<=1_000_000:
                        raw=p.read_text(errors="replace").lower()
                        for keyword,framework in {"django":"django","fastapi":"fastapi","flask":"flask","express":"express","react":"react","vue":"vue","@angular/core":"angular","spring-boot":"spring","laravel/framework":"laravel","symfony/":"symfony","rails":"rails","microsoft.aspnetcore":"aspnet"}.items():
                            if keyword in raw:frameworks.add(framework)
                except OSError:pass
            if name=="package.json":languages.add("javascript")
            if name in {"go.mod","go.sum"}:languages.add("go")
            if name in {"pyproject.toml","requirements.txt","uv.lock","poetry.lock","pipfile.lock"}:languages.add("python")
            if name=="composer.lock":languages.add("php")
            if name=="gemfile.lock":languages.add("ruby")
            if name=="cargo.lock":languages.add("rust")
            if name=="pom.xml":languages.add("java")
            if suf==".csproj":languages.add("csharp")
            if suf in {".yaml",".yml",".json"} and p.stat().st_size<=1_000_000:
                try:
                    head=p.read_text(errors="replace")[:5000].lower()
                    if "apiversion" in head and "kind" in head:frameworks.add("kubernetes");languages.add("kubernetes")
                    if "awstemplateformatversion" in head or "aws::" in head:frameworks.add("cloudformation");languages.add("cloudformation")
                except OSError:pass
            if ".github" in p.parts and "workflows" in p.parts and suf in {".yaml",".yml"}:frameworks.add("github-actions")
    selected,skipped=choose_tools(languages,frameworks,has_lockfiles,target_url,enable_optional)
    return ProjectProfile(source=source,workspace_path=str(workspace_path),languages=sorted(languages),frameworks=sorted(frameworks),has_docker=has_docker,has_lockfiles=has_lockfiles,target_url=target_url,selected_tools=selected,skipped_tools=skipped)
