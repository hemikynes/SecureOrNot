"""Declarative registry of P0 engines, independent of adapters and web UI."""
from dataclasses import dataclass
from pathlib import Path
import os
import json
from functools import lru_cache

from . import platform_support

HOME=platform_support.engines_root()
@dataclass(frozen=True)
class Engine:
    id:str
    repo:str
    version:str
    license:str
    kind:str
    executable:str
    data:tuple=()
    languages:tuple=()
    optional:bool=False
    target:bool=False

ENGINES=(
 Engine("gitleaks","gitleaks/gitleaks","8.30.1","MIT","native","bin/gitleaks"),
 Engine("trivy","aquasecurity/trivy","0.77.0","Apache-2.0","native","bin/trivy",("db/trivy",)),
 Engine("bandit","PyCQA/bandit","1.9.4","Apache-2.0","python","venv/bandit/bin/bandit",languages=("python",)),
 Engine("semgrep","semgrep/semgrep","1.190.0","LGPL-2.1; Registry rules internal only","python","venv/semgrep/bin/semgrep",("rules/semgrep",),("python","javascript","typescript","go","java","kotlin","csharp","php","ruby","rust","dockerfile","terraform")),
 Engine("wapiti","wapiti-scanner/wapiti","3.3.8","GPL-2.0","python","venv/wapiti/bin/wapiti",target=True),
 Engine("zap","zaproxy/zaproxy","2.17.1","Apache-2.0","java","wheels/zap",target=True),
 Engine("pip_audit","pypa/pip-audit","2.10.1","Apache-2.0","python","venv/pip-audit/bin/pip-audit",("db/pip-audit-pypi",),languages=("python",),optional=True),
 Engine("nuclei","projectdiscovery/nuclei","3.11.1","MIT","native","bin/nuclei",("nuclei-templates-safe",),optional=True,target=True),
 Engine("osv","google/osv-scanner","2.8.0","Apache-2.0","native","bin/osv-scanner",("db/osv",)),
 Engine("syft","anchore/syft","1.58.0","Apache-2.0","native","bin/syft"),
 Engine("zizmor","zizmorcore/zizmor","1.33.1","MIT","native","bin/zizmor"),
 Engine("hadolint","hadolint/hadolint","2.17.0","GPL-3.0","native","bin/hadolint",languages=("dockerfile",)),
 Engine("shellcheck","koalaman/shellcheck","0.12.0","GPL-3.0","native","bin/shellcheck",languages=("shell",)),
 Engine("retire","RetireJS/retire.js","6.1.3","Apache-2.0","node","node/retire/lib/cli.js",("db/retire",),("javascript","typescript")),
 Engine("checkov","bridgecrewio/checkov","3.4.15","Apache-2.0","python","venv/checkov/bin/checkov",languages=("terraform","dockerfile","yaml","kubernetes","cloudformation")),
 Engine("actionlint","rhysd/actionlint","1.7.12","MIT","native","bin/actionlint",optional=True),
 Engine("cppcheck","cppcheck-opensource/cppcheck","2.23.0","GPL-3.0","prepared","bin/cppcheck",languages=("c","cpp")),
 Engine("sslyze","nabla-c0d3/sslyze","7.0.1","AGPL-3.0","python","venv/sslyze/bin/sslyze",optional=True,target=True),
 Engine("flawfinder","david-a-wheeler/flawfinder","2.0.20","GPL-2.0","python","venv/flawfinder/bin/flawfinder",languages=("c","cpp"),optional=True),
 Engine("gosec","securego/gosec","2.30.0","Apache-2.0","native","bin/gosec",languages=("go",)),
 Engine("foxguard","0sec-labs/foxguard","0.15.0","Apache-2.0","native","bin/foxguard"),
)
REGISTRY={e.id:e for e in ENGINES}
ENGINE_NAMES={
 "gitleaks":"Gitleaks","trivy":"Trivy","bandit":"Bandit","semgrep":"Semgrep","wapiti":"Wapiti",
 "zap":"OWASP ZAP","pip_audit":"pip-audit","nuclei":"Nuclei","osv":"OSV-Scanner","syft":"Syft",
 "zizmor":"Zizmor","hadolint":"Hadolint","shellcheck":"ShellCheck","retire":"Retire.js",
 "checkov":"Checkov","actionlint":"actionlint","cppcheck":"Cppcheck","sslyze":"SSLyze",
 "flawfinder":"Flawfinder","gosec":"gosec","foxguard":"Foxguard",
}

def engine_display_name(id):return ENGINE_NAMES.get(id,id)

# Acceptance belongs to an exact version and scope, not merely an installed executable.
ACCEPTED_RELEASES = {'actionlint': '1.7.12', 'bandit': '1.9.4', 'checkov': '3.4.15', 'cppcheck': '2.23.0', 'flawfinder': '2.0.20', 'foxguard': '0.15.0', 'gitleaks': '8.30.1', 'gosec': '2.30.0', 'hadolint': '2.17.0', 'osv': '2.8.0', 'pip_audit': '2.10.1', 'retire': '6.1.3', 'semgrep': '1.190.0', 'shellcheck': '0.12.0', 'sslyze': '7.0.1', 'syft': '1.58.0', 'trivy': '0.77.0', 'wapiti': '3.3.8', 'zizmor': '1.33.1'}
OFFLINE_FIXTURE_ENGINES = {"wapiti", "sslyze"}
LIMITED_TARGET_ENGINES = {"nuclei", "zap"}


def release_acceptance(id, installed):
    if installed == "not installed":
        return "missing"
    if id in LIMITED_TARGET_ENGINES:
        return "limited"
    if ACCEPTED_RELEASES.get(id) != installed:
        return "unverified_version"
    if id in OFFLINE_FIXTURE_ENGINES:
        return "offline_fixtures"
    return "static_verified"

def active_generation(id,home=HOME):
    directory=Path(home)/"managed"/id
    pointer_target=platform_support.pointer_generation(directory,"active.json")
    if pointer_target and (pointer_target/"manifest.json").is_file():
        return pointer_target
    location=directory/"active"
    if location.is_symlink():
        target=location.resolve()
        if target.parent==location.parent.resolve() and (target/"manifest.json").is_file():
            return target
    return None
def engine_path(id,home=HOME):
    path=active_generation(id,home)
    if path:
        manifest=json.loads((path/"manifest.json").read_text())
        return path/manifest["entry"]
    return home/REGISTRY[id].executable
def engine_version(id,home=HOME):
    path=active_generation(id,home)
    if path:
        return json.loads((path/"manifest.json").read_text())["version"]
    return REGISTRY[id].version
def rule_pack_names(languages,frameworks):
    mapping={"python":"python","javascript":"javascript","typescript":"typescript","go":"golang","java":"java","kotlin":"kotlin","csharp":"csharp","php":"php","ruby":"ruby","rust":"rust","dockerfile":"dockerfile","terraform":"terraform"}
    result={mapping[l] for l in languages if l in mapping}
    if "django" in frameworks:result.add("django")
    return result
def choose_tools(languages,frameworks,has_lockfiles,target_url,enable_optional,profile="standard",custom=None):
    langs=set(languages)
    selected=[];skipped={}
    for e in ENGINES:
        reason=None
        if profile=="custom" and e.id not in (custom or ()): reason="Not selected"
        elif profile=="quick" and e.id not in ("gitleaks","bandit","semgrep","zizmor","hadolint","shellcheck","foxguard"): reason="Not selected in quick profile"
        elif e.target and not target_url:reason="Hedef URL verilmedi (yalnızca statik tarama)"
        elif e.id=="osv" and not has_lockfiles:reason="No dependency manifest or lockfile"
        elif e.id=="checkov" and not (langs.intersection({"terraform","dockerfile","kubernetes","cloudformation"}) or set(frameworks).intersection({"github-actions","kubernetes","cloudformation"})):reason="No applicable IaC files"
        elif e.id in {"zizmor","actionlint"} and "github-actions" not in frameworks:reason="No GitHub Actions workflow"
        elif e.id=="pip_audit":
            # Offline pip-audit is an optional source engine. When optional engines
            # are explicitly enabled (Deep always enables them; Standard can via
            # Advanced options) it must be selected and evaluated by its adapter.
            # The adapter still enforces a regular requirements.txt and a verified
            # offline PyPI snapshot before producing a PASS/PARTIAL result.
            explicitly_custom = profile=="custom" and bool(custom) and e.id in custom
            if not (enable_optional or explicitly_custom):
                reason="İsteğe bağlı motor (varsayılan olarak kapalı)"
        elif e.optional and not enable_optional and not (profile=="custom" and custom and e.id in custom):reason="İsteğe bağlı araç (varsayılan olarak kapalı)"
        elif e.languages and not langs.intersection(e.languages):reason="No applicable language"
        if reason:skipped[e.id]=reason
        else:selected.append(e.id)
    return selected,skipped

def data_path(id,rel,home=HOME):
    directory=Path(home)/"managed"/id
    pointer_target=platform_support.pointer_generation(directory,"data-active.json")
    if pointer_target and (pointer_target/"manifest.json").is_file():
        return pointer_target/"payload"
    pointer=directory/"data-active"
    if pointer.is_symlink():
        target=pointer.resolve()
        if target.parent==pointer.parent.resolve() and (target/"manifest.json").is_file():
            return target/"payload"
    if platform_support.IS_WINDOWS:
        try:
            default_home=Path(home).resolve()==Path(HOME).resolve()
        except OSError:
            default_home=False
        if default_home:
            return platform_support.security_data_root()/id/rel
        return Path(home)/rel
    return Path(home)/rel
