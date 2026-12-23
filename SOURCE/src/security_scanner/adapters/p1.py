"""Static P1 engines. No project executes, no source egress or dependency resolution."""
from __future__ import annotations
import json,os,time,threading,re
from pathlib import Path
from .base import BaseAdapter,SCANNER_HOME,run_cmd
from ..registry import engine_path,engine_version,data_path,active_generation
from ..models import Finding,ToolRun,ToolStatus,Severity
from ..redaction import redact_text
from ..sca_identity import fingerprint,alias
from .. import platform_support
S={"critical":Severity.CRITICAL,"high":Severity.HIGH,"error":Severity.HIGH,"medium":Severity.MEDIUM,"warning":Severity.MEDIUM,"low":Severity.LOW,"info":Severity.LOW,"informational":Severity.INFO,"style":Severity.INFO}
def severity(v):return S.get(str(v).lower(),Severity.MEDIUM)
def lp(v):return platform_support.strip_long_path(str(v)) if v else v
def files(root,predicate):
    def visible(path):
        logical=platform_support.strip_long_path(path)
        return Path(logical) if len(logical)<240 else Path(path)
    for folder,dirs,names in os.walk(platform_support.to_long_path(root),followlinks=False):
        dirs[:]=[d for d in dirs if d not in {".git","node_modules",".venv","venv","__pycache__","dist","build"} and not platform_support.is_link_like(Path(folder)/d)]
        for name in names:
            p=Path(folder)/name
            if not platform_support.is_link_like(p) and predicate(p):yield visible(p)
def score(v):
    try:
        cv=float(v)
        return Severity.CRITICAL if cv>=9 else Severity.HIGH if cv>=7 else Severity.MEDIUM if cv>=4 else Severity.LOW if cv>0 else Severity.INFO
    except (ValueError,TypeError):return Severity.MEDIUM
_OSV_PYPI_NAMES = {"requirements.txt", "uv.lock", "poetry.lock", "pipfile.lock"}
_OSV_NPM_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}

# Foxguard is a native offline SAST engine.  Only its top-level scan command is
# ever invoked.  SCA (OSV lookup), secrets, PQC diff/fix/PR modes, external rule
# loading and git-hosting integrations are deliberately never passed.
_FOXGUARD_FORBIDDEN_TOKENS = {
    "sca", "--sca", "--sca-offline", "--sca-db", "--sca-cache",
    "secrets", "pqc", "--rules", "--codeql-db", "--github-pr",
    "--fix", "--baseline", "--write-baseline", "--pr-policy",
    "--pr-policy-version", "--pr-scope", "--pr-policy-output",
    "init", "diff", "tui", "graph", "lsp",
}
_FOXGUARD_NOTE = "Offline SAST only; SCA/secrets/PQC modes disabled"


def foxguard_command(binary, workspace_arg, config_path):
    """Build the fixed offline-only Foxguard scan command (no SCA/network mode)."""
    cmd = [str(binary), "--format", "json", "--config", str(config_path), str(workspace_arg)]
    for token in cmd[1:]:
        if token.strip().lower() in _FOXGUARD_FORBIDDEN_TOKENS:
            raise ValueError("Forbidden Foxguard integration mode: " + token)
    return cmd


def _foxguard_confidence(value):
    if isinstance(value, (int, float)):
        score_value = float(value)
        return "HIGH" if score_value >= 0.8 else "MEDIUM" if score_value >= 0.5 else "LOW"
    text = str(value or "").strip().upper()
    if text in {"HIGH", "MEDIUM", "LOW"}:
        return text
    try:
        return _foxguard_confidence(float(text))
    except (TypeError, ValueError):
        return "MEDIUM"


def _foxguard_cwe(value):
    if isinstance(value, (list, tuple)):
        value = next((x for x in value if x), None)
    if value is None:
        return None
    text = str(value).strip()
    if text.isdigit():
        return "CWE-" + text
    return text.upper() if text.lower().startswith("cwe-") else text


def _foxguard_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _osv_offline_ecosystems():
    manifest = data_path("osv", "db/osv", SCANNER_HOME) / "manifest.json"
    try:
        rows = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    if not isinstance(rows, list):
        return set()
    return {str(row.get("ecosystem") or "").strip().casefold() for row in rows if isinstance(row, dict)}


class P1Adapter(BaseAdapter):
    timeout_sec=180
    def __init__(self,name):self.name=name
    def is_available(self):
        if self.name=="gosec" and not (self._go_bin_dir()/("go.exe" if platform_support.IS_WINDOWS else "go")).is_file():return False,"Verified Go runtime missing"
        if self.name=="retire" and platform_support.IS_WINDOWS and not (platform_support.runtime_dir("node")/"node.exe").is_file():return False,"Verified Node runtime missing"
        return (True,engine_version(self.name,SCANNER_HOME)) if engine_path(self.name,SCANNER_HOME).is_file() else (False,"Approved engine binary missing")
    @staticmethod
    def _go_bin_dir():
        if platform_support.IS_WINDOWS:
            candidates=[platform_support.runtime_dir("go1.27.5")/"bin",platform_support.data_root()/"runtimes"/"go1.27.5"/"bin",Path(SCANNER_HOME).parent/"runtimes"/"go1.27.5"/"bin"]
            for candidate in candidates:
                if (candidate/"go.exe").is_file():return candidate
            return candidates[0]
        return SCANNER_HOME/"runtimes"/"go1.27.5"/"bin"
    def run(self,profile,raw_dir,cancel_event=None,timeout_scale=1.0):
        ok,v=self.is_available()
        if not ok:return ToolRun(self.name,ToolStatus.UNSUPPORTED,reason=v),[]
        root=Path(profile.workspace_path);root_arg=platform_support.fs_dir_path(root);long_target=platform_support.tree_needs_long_path(root);binary=str(engine_path(self.name,SCANNER_HOME));start=time.monotonic()
        if self.name=="cppcheck" and platform_support.IS_WINDOWS:
            # Cppcheck locates its cfg directory from its own executable path; the
            # 8.3 short path keeps that lookup ASCII-safe under Unicode user-data roots.
            binary=platform_support.windows_short_path(binary)
        env={"SYFT_CHECK_FOR_APP_UPDATE":"false","ZIZMOR_OFFLINE":"1","OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY":str(data_path("osv","db/osv",SCANNER_HOME))}
        output=[];partial=False;notes=[];limit=max(1,int(self.timeout_sec*timeout_scale))
        def execute(cmd,allowed,cwd=None):
            nonlocal partial
            remaining=max(1,int(limit-(time.monotonic()-start)))
            rc,out,err,cancelled=run_cmd(cmd,timeout_sec=remaining,env=env,cancel_event=cancel_event,cwd=cwd)
            if cancelled:raise InterruptedError
            if rc not in allowed:partial=True;notes.append("Engine exit "+str(rc))
            if not out.strip():
                if rc==0:return []
                partial=True;return []
            try:return json.loads(out)
            except json.JSONDecodeError:partial=True;notes.append("Invalid engine output");return []
        try:
            if self.name=="foxguard":
                config=raw_dir/"foxguard-empty.yml"
                config.write_text("",encoding="utf-8")
                cmd=foxguard_command(binary,root_arg,config)
                rc,out,err,cancelled=run_cmd(cmd,timeout_sec=limit,cancel_event=cancel_event)
                if cancelled:
                    config.unlink(missing_ok=True)
                    raise InterruptedError
                config.unlink(missing_ok=True)
                notes.append(_FOXGUARD_NOTE)
                data=None
                if rc not in {0,1}:
                    partial=True;notes.append("Foxguard exit "+str(rc))
                if not out.strip():
                    partial=True;notes.append("Empty Foxguard output")
                else:
                    try:data=json.loads(out)
                    except json.JSONDecodeError:
                        partial=True;notes.append("Invalid Foxguard output");data=None
                if isinstance(data,dict):
                    scanner=data.get("scanner") or {}
                    reported=str(scanner.get("version") or "").strip()
                    if reported and reported!=str(v):
                        partial=True;notes.append("Foxguard reported version "+reported)
                    if long_target:
                        notes.append("Long-path target: Foxguard scanned via extended-length path")
                    for row in data.get("findings") or []:
                        if not isinstance(row,dict):continue
                        rule=str(row.get("rule_id") or "foxguard")
                        description=str(row.get("description") or "Foxguard static analysis finding")
                        flow=[]
                        source_line=_foxguard_int(row.get("source_line"))
                        sink_line=_foxguard_int(row.get("sink_line"))
                        if row.get("source_description"):
                            flow.append("source: "+str(row.get("source_description"))+(f" (line {source_line})" if source_line else ""))
                        if row.get("sink_description"):
                            flow.append("sink: "+str(row.get("sink_description"))+(f" (line {sink_line})" if sink_line else ""))
                        if flow:
                            description=description+" | Data flow: "+"; ".join(flow)
                        remediation=str(row.get("fix_suggestion") or "")
                        if row.get("dep_fixed_version"):
                            remediation=(remediation+" | Fixed version: "+str(row.get("dep_fixed_version"))).strip(" |")
                        evidence=str(row.get("snippet") or "")
                        if row.get("dep_name"):
                            evidence=f"{row.get('dep_name')}=={row.get('dep_version','')}"
                        file_value=lp(str(row.get("file") or "")) or None
                        if file_value and platform_support.IS_WINDOWS and len(file_value)>2 and not re.match(r"^[A-Za-z]:[\\/]",file_value):
                            file_value=str(Path(root)/file_value)
                        title=description.split(" | Data flow:",1)[0][:180] or rule
                        output.append(Finding(self.name,rule,title,severity(row.get("severity")),_foxguard_confidence(row.get("confidence")),cwe=_foxguard_cwe(row.get("cwe")),file_path=file_value,line=_foxguard_int(row.get("line")),description=redact_text(description,1000),remediation=redact_text(remediation),redacted_evidence=redact_text(evidence)))
            elif self.name=="gosec":
                import tempfile,shutil
                go=self._go_bin_dir()
                modules=list(files(root,lambda p:p.name=="go.mod"))
                if not modules:return ToolRun(self.name,ToolStatus.PARTIAL,reason="Go module is required for offline type analysis",version=v),[]
                for original in modules[:20]:
                    if time.monotonic()-start>=limit:partial=True;notes.append("Go scan budget reached");break
                    with tempfile.TemporaryDirectory(prefix="gosec-",dir=raw_dir) as td:
                        tmp=Path(td);project=tmp/"src";project.mkdir()
                        m=original.read_text(errors="replace")
                        if any(re.search(r"=>\s*(\.|/|[A-Za-z]:)",x) for x in m.splitlines()):
                            partial=True;notes.append("Local Go replacement excluded");continue
                        retained=0
                        for q in files(original.parent,lambda p:p.suffix==".go" or p.name in {"go.mod","go.sum"}):
                            if q.name!="go.mod" and next((a for a in q.parents if (a/"go.mod").is_file()),None)!=original.parent:continue
                            if q.name=="go.mod" and q!=original:continue
                            retained+=q.stat().st_size
                            if retained>64*1024**2:break
                            dst=project/q.relative_to(original.parent);dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(q,dst)
                        if retained>64*1024**2:partial=True;notes.append("Go source size limit");continue
                        gocache=SCANNER_HOME/"cache"/"gosec-go1.27.5";gocache.mkdir(parents=True,exist_ok=True)
                        go_env={"HOME":str(tmp),"USERPROFILE":str(tmp),"TEMP":str(tmp),"TMP":str(tmp),"PATH":str(go)+os.pathsep+(os.environ.get("PATH","") if platform_support.IS_WINDOWS else "/usr/bin:/bin"),"GOTOOLCHAIN":"local","GOPROXY":"off","GOSUMDB":"off","GOPRIVATE":"","GONOPROXY":"","GOVCS":"*:off","GOWORK":"off","GOENV":"off","CGO_ENABLED":"0","GOPACKAGESDRIVER":"off","GOFLAGS":"-mod=readonly","GOCACHE":str(gocache),"GOMODCACHE":str(tmp/"modcache"),"GOPATH":str(tmp/"gopath"),"GOGC":"75","GOMEMLIMIT":"450MiB","GOMAXPROCS":"2"}
                        if "SystemRoot" in os.environ:go_env["SystemRoot"]=os.environ["SystemRoot"]
                        env.update(go_env)
                        if platform_support.IS_WINDOWS:
                            data=execute([binary,"-fmt=json","-concurrency=2","./..."],{0,1},cwd=str(project))
                        else:
                            data=execute(["/usr/bin/env","-C",str(project),binary,"-fmt=json","-concurrency=2","./..."],{0,1})
                        if not isinstance(data,dict):partial=True;continue
                        if data.get("Golang errors"):partial=True;notes.append("Go package errors; external modules not downloaded")
                        for item in data.get("Issues") or []:
                            q=Path(item.get("file",""))
                            try:path=original.parent/q.resolve().relative_to(project) if q.is_absolute() else original.parent/q
                            except ValueError:continue
                            try:line=int(str(item.get("line","")).split("-")[0])
                            except ValueError:line=None
                            cwe=item.get("cwe") or {}
                            output.append(Finding(self.name,item.get("rule_id","gosec"),redact_text(item.get("details","Go security finding")),severity(item.get("severity")),confidence=str(item.get("confidence") or "MEDIUM").upper(),cwe=("CWE-"+str(cwe["id"]) if cwe.get("id") else None),file_path=platform_support.strip_long_path(str(path)),line=line,redacted_evidence=redact_text(item.get("code",""))))
                if len(modules)>20:partial=True;notes.append("Go module count limit")
            elif self.name=="retire":
                generation=active_generation("retire",SCANNER_HOME)
                database=generation/"jsrepository.json"
                ignore=raw_dir/"retire-ignore.txt";ignore.write_text("")
                retire_args=[binary,"--path",str(root_arg),"--jsrepo",str(database),"--ignorefile",str(ignore),"--nocache","--cachedir",str(raw_dir/"retire-cache"),"--outputformat","json"]
                if platform_support.IS_WINDOWS:
                    manifest=json.loads((generation/"manifest.json").read_text(encoding="utf-8"))
                    node_exe=platform_support.runtime_dir("node")/"node.exe"
                    cli=generation/manifest.get("cli","node_modules/retire/lib/cli.js")
                    retire_args=[str(node_exe),str(cli),"--path",str(root_arg),"--jsrepo",str(database),"--ignorefile",str(ignore),"--nocache","--cachedir",str(raw_dir/"retire-cache"),"--outputformat","json"]
                data=execute(retire_args,{0,13})
                for row in data.get("data",[]) if isinstance(data,dict) else []:
                    for pkg in row.get("results",[]):
                        for item in pkg.get("vulnerabilities",[]):
                            ids=item.get("identifiers",{});cve=ids.get("CVE",[])
                            rule=alias(cve,ids.get("githubID") or ("RETIRE-"+str(ids.get("retid") or ids.get("issue") or item.get("below"))))
                            name=pkg.get("component","JavaScript");version=pkg.get("version","")
                            output.append(Finding(self.name,rule,f"{name}: {rule}",severity(item.get("severity")),confidence="HIGH" if pkg.get("detection")=="hash" else "MEDIUM",cwe=(item.get("cwe") or [None])[0],file_path=lp(row.get("file")),description=redact_text(ids.get("summary","")),remediation="Upgrade to supported version; affected below "+str(item.get("below","unknown")),redacted_evidence=f"{name}=={version}"))
                ignore.unlink(missing_ok=True)
            elif self.name=="checkov":
                frameworks=[]
                if "terraform" in profile.languages:frameworks.append("terraform")
                if "dockerfile" in profile.languages:frameworks.append("dockerfile")
                for key,framework in (("github-actions","github_actions"),("kubernetes","kubernetes"),("cloudformation","cloudformation")):
                    if key in profile.frameworks:frameworks.append(framework)
                if not frameworks:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No supported IaC inputs",version=v),[]
                config=raw_dir/"checkov-config.yaml";config.write_text("{}")
                env.update({"BC_API_KEY":"","PRISMA_API_URL":"","CHECKOV_SKIP_DOWNLOAD":"true","LOG_LEVEL":"ERROR","HOME":str(raw_dir),"CHECKOV_MAX_CONCURRENCY":"2"})
                data=execute([binary,"-d",str(root_arg),"--config-file",str(config),"--framework",*frameworks,"--skip-download","--download-external-modules","false","--output","json","--quiet"],{0,1})
                for result in data if isinstance(data,list) else [data] if isinstance(data,dict) else []:
                    checks=result.get("results",{})
                    for row in checks.get("failed_checks",[]):
                        line=(row.get("file_line_range") or [None])[0]
                        rule=row.get("check_id","checkov")
                        evidence=" ".join(str(x[1]) for x in (row.get("code_block") or []) if isinstance(x,list) and len(x)>1)[:500]
                        output.append(Finding(self.name,rule,row.get("check_name","IaC finding"),severity(row.get("severity") or "medium"),confidence="MEDIUM",file_path=lp(row.get("file_abs_path") or row.get("repo_file_path")),line=line,description=redact_text(row.get("description") or "Offline policy violation; verify context"),remediation=redact_text(row.get("guideline") or ""),redacted_evidence=redact_text(evidence)))
                    skipped=len(checks.get("skipped_checks",[]))
                    if skipped:notes.append(f"Source-suppressed policies: {skipped}");partial=True
                    if checks.get("parsing_errors"):notes.append("IaC parsing errors");partial=True
                config.unlink(missing_ok=True)
            elif self.name=="sslyze":
                from urllib.parse import urlsplit
                import ipaddress
                from .base import dast_namespace_prefix,dast_effective_url,shred_or_unlink
                u=urlsplit(profile.target_url or "")
                if u.scheme!="https" or not u.hostname or u.username or u.password:return ToolRun(self.name,ToolStatus.SKIPPED,reason="Explicit HTTPS target required",version=v),[]
                ns,err=dast_namespace_prefix(profile.target_url)
                try:loopback=ipaddress.ip_address(u.hostname).is_loopback
                except ValueError:loopback=False
                if err or not (ns or loopback):return ToolRun(self.name,ToolStatus.UNSUPPORTED,reason="Only isolated local TLS targets supported",version=v),[]
                effective=urlsplit(dast_effective_url(profile.target_url,ns))
                target=f"{effective.hostname}:{effective.port or 443}"
                if ":" in effective.hostname:target=f"[{effective.hostname}]:{effective.port or 443}"
                out=raw_dir/"sslyze.json"
                rc,stdout,err,cancelled=run_cmd(ns+[binary,"--quiet","--json_out",str(out),"--tls_config","disable","--certinfo","--tlsv1","--tlsv1_1","--tlsv1_2","--tlsv1_3",target],timeout_sec=limit,cancel_event=cancel_event)
                if cancelled:
                    shred_or_unlink(out);raise InterruptedError
                try:
                    data=json.loads(out.read_text())
                    for server in data.get("server_scan_results",[]):
                        if server.get("scan_status")!="COMPLETED":partial=True;notes.append("TLS scan incomplete");continue
                        for k,test in server.get("scan_result",{}).items():
                            if not test or k not in {"certificate_info","tls_1_0_cipher_suites","tls_1_1_cipher_suites","tls_1_2_cipher_suites","tls_1_3_cipher_suites"}:continue
                            if test.get("status")!="COMPLETED":partial=True;notes.append(k+" incomplete");continue
                            result=test.get("result",{})
                            if k in {"tls_1_0_cipher_suites","tls_1_1_cipher_suites"} and result.get("is_tls_version_supported"):
                                output.append(Finding(self.name,"deprecated-"+result["tls_version_used"],"Deprecated protocol "+result["tls_version_used"],Severity.HIGH,confidence="HIGH",cwe="CWE-326",url=profile.target_url,remediation="Disable obsolete TLS versions; use TLS 1.2/1.3."))
                            if k=="tls_1_2_cipher_suites" and result.get("is_tls_version_supported"):
                                for row in result.get("accepted_cipher_suites",[]):
                                    cipher=row.get("cipher_suite",{});name=cipher.get("name","")
                                    if any(x in name for x in ("RC4","3DES","NULL","EXPORT","MD5")) or cipher.get("is_anonymous"):
                                        output.append(Finding(self.name,"weak-cipher-"+name,"Weak TLS cipher "+name,Severity.HIGH,confidence="HIGH",cwe="CWE-327",url=profile.target_url,remediation="Disable weak cipher suites."))
                            if k=="certificate_info":
                                for cert in result.get("certificate_deployments",[]):
                                    validation=cert.get("path_validation_results",[])
                                    if validation and not any(x.get("was_validation_successful") for x in validation):
                                        output.append(Finding(self.name,"certificate-untrusted","Certificate chain not trusted by bundled trust stores",Severity.MEDIUM,confidence="HIGH",cwe="CWE-295",url=profile.target_url,remediation="Validate expected private CA or install a trusted certificate chain."))
                    if not data.get("server_scan_results") or rc:partial=True
                except (OSError,ValueError):partial=True;notes.append("Invalid TLS scan output")
                finally:shred_or_unlink(out)
                notes.append("Protocol, weak cipher and trust checks only; no external target or online trust update")
            elif self.name=="flawfinder":
                import csv,io
                inputs=list(files(root,lambda p:p.suffix.lower() in {".c",".h",".cpp",".cc",".cxx",".hpp"}))
                if not inputs:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No C/C++ source",version=v),[]
                for i in range(0,len(inputs),40):
                    if time.monotonic()-start>=limit:partial=True;break
                    rc,out,err,cancelled=run_cmd([binary,"--csv","--quiet","--neverignore",*[str(p) for p in inputs[i:i+40]]],timeout_sec=max(1,int(limit-(time.monotonic()-start))),cancel_event=cancel_event)
                    if cancelled:raise InterruptedError
                    if rc:partial=True;notes.append("Flawfinder exit "+str(rc))
                    for row in csv.DictReader(io.StringIO(out)):
                        level=int(row.get("Level") or 0)
                        cwe=re.search(r"CWE-\d+",row.get("CWEs",""))
                        output.append(Finding(self.name,"flawfinder-"+row.get("Name","api"),row.get("Warning","Potential dangerous API"),Severity.HIGH if level>=4 else Severity.MEDIUM if level>=2 else Severity.LOW,confidence="LOW",cwe=cwe.group() if cwe else None,file_path=lp(row.get("File")),line=int(row["Line"]) if (row.get("Line") or "").isdigit() else None,description=redact_text(row.get("Warning","")),remediation=redact_text(row.get("Suggestion","")),redacted_evidence=redact_text(row.get("Context",""))))
                notes.append("Lexical heuristic only; review actual use and reachability")
            elif self.name=="cppcheck":
                import xml.etree.ElementTree as ET
                inputs=list(files(root,lambda p:p.suffix.lower() in {".c",".h",".cpp",".cc",".cxx",".hpp"}))
                if not inputs:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No C/C++ source",version=v),[]
                # No compilation database, addons or project commands.
                listing=raw_dir/"cppcheck-files.txt";listing.write_text("\n".join(platform_support.windows_short_path(str(x)) if platform_support.IS_WINDOWS else str(x) for x in inputs)+"\n")
                listing_arg=platform_support.windows_short_path(str(listing)) if platform_support.IS_WINDOWS else str(listing)
                rc,out,err,cancelled=run_cmd([binary,"--xml","--xml-version=2","--enable=warning,performance,portability","--error-exitcode=1","--quiet","-j2","--file-list="+listing_arg],timeout_sec=limit,cancel_event=cancel_event)
                listing.unlink(missing_ok=True)
                if cancelled:raise InterruptedError
                try:
                    tree=ET.fromstring(err[err.index("<?xml"):])
                    for row in tree.findall(".//error"):
                        loc=row.find("location");line=loc.get("line") if loc is not None else None
                        if row.get("id") in {"missingInclude","missingIncludeSystem","unmatchedSuppression"}:partial=True;continue
                        file_value=loc.get("file") if loc is not None else None
                        if file_value and platform_support.IS_WINDOWS:
                            file_value=platform_support.windows_long_path(os.path.normpath(file_value))
                        output.append(Finding(self.name,row.get("id","cppcheck"),row.get("msg","C/C++ finding"),severity(row.get("severity")),confidence="LOW" if row.get("inconclusive") else "MEDIUM",cwe="CWE-"+row.get("cwe") if row.get("cwe") else None,file_path=lp(file_value),line=int(line) if line and line.isdigit() else None,description=redact_text(row.get("verbose",""))))
                    if rc not in {0,1}:partial=True;notes.append("Cppcheck exit "+str(rc))
                except (ValueError,ET.ParseError):partial=True;notes.append("Invalid Cppcheck output")
            elif self.name=="actionlint":
                inputs=[p for p in files(root,lambda p:p.suffix.lower() in {".yaml",".yml"} and ".github" in p.parts and "workflows" in p.parts)]
                if not inputs:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No workflow files",version=v),[]
                config=raw_dir/"actionlint-config.yaml";config.write_text("{}")
                data=execute([binary,"-config-file",str(config),"-shellcheck=","-pyflakes=","-format","{{json .}}",*[str(p) for p in inputs]],{0,1})
                for row in data if isinstance(data,list) else []:
                    raw_path=lp(row.get("filepath") or "")
                    output.append(Finding(self.name,"actionlint-"+str(row.get("kind","lint")),row.get("message","Workflow validation"),Severity.MEDIUM,confidence="MEDIUM",file_path=lp(os.path.abspath(raw_path)) if raw_path else None,line=row.get("line"),description="Workflow syntax/validation; verify context"))
                config.unlink(missing_ok=True)
            elif self.name=="osv":
                other={"go.mod","go.sum","cargo.lock","composer.lock","gemfile.lock","pom.xml","packages.lock.json","nuget.config"}
                if any(p.name.lower() in other for p in files(root,lambda p:True)):
                    partial=True;notes.append("Offline advisory data covers PyPI/npm only; other ecosystems unassessed")
                # Directory walking can inherit a parent .gitignore outside the immutable
                # upload root. Explicitly enumerate supported local lockfiles instead.
                pypi_supported={"uv.lock","poetry.lock","pipfile.lock","requirements.txt"}
                inputs=list(files(root,lambda p:p.name.lower() in pypi_supported or p.name.lower() in _OSV_NPM_NAMES or (p.name.lower().startswith("requirements") and p.suffix.lower()==".txt")))
                if not inputs:return ToolRun(self.name,ToolStatus.PARTIAL,reason="No supported pinned PyPI/npm lockfiles; source resolution disabled",version=v),[]
                npm_inputs=[p for p in inputs if p.name.lower() in _OSV_NPM_NAMES]
                pypi_inputs=[p for p in inputs if p not in npm_inputs]
                if npm_inputs and not pypi_inputs and any(p.name=="package.json" for p in files(root,lambda p:p.name=="package.json")):
                    partial=True;notes.append("npm manifest without pinned lockfile; no dependency resolution")
                ecosystems=_osv_offline_ecosystems()
                pypi_available="pypi" in ecosystems
                npm_available="npm" in ecosystems
                eligible=[]
                if pypi_inputs:
                    if pypi_available:eligible.extend(pypi_inputs)
                    else:
                        partial=True;notes.append("Offline OSV advisory data for PyPI is unavailable; PyPI lockfiles skipped offline")
                if npm_inputs:
                    if npm_available:eligible.extend(npm_inputs)
                    else:
                        partial=True;notes.append("Offline OSV advisory data covers PyPI only; npm lockfiles skipped offline")
                if not eligible:
                    if pypi_inputs and not pypi_available:reason="Offline OSV advisory data for PyPI is unavailable; PyPI lockfiles skipped offline"
                    else:reason="Offline OSV advisory data covers PyPI only; npm lockfiles skipped offline"
                    return ToolRun(self.name,ToolStatus.PARTIAL,reason=reason,version=v),[]
                args=[binary,"scan","source","--offline","--no-resolve","--format","json"]
                for p in eligible:args.extend(["--lockfile",str(p)])
                data=execute(args,{0,1})
                if not isinstance(data,dict):
                    partial=True;notes.append("Offline OSV local database unavailable for requested ecosystem; results incomplete")
                else:
                    notes.append("Explicit local lockfile inputs: "+str(len(eligible)))
                    for result in data.get("results",[]):
                        location=result.get("source",{}).get("path","")
                        for row in result.get("packages",[]):
                            pkg=row.get("package",{});name=pkg.get("name","");version=pkg.get("version","");purl=pkg.get("purl","")
                            groups={a:group for group in row.get("groups",[]) for a in group.get("ids",[])}
                            seen=set()
                            for vuln in row.get("vulnerabilities",[]):
                                vid=vuln.get("id","OSV");group=groups.get(vid,{})
                                key=alias(group.get("aliases",[])+vuln.get("aliases",[]),vid)
                                if key in seen:continue
                                seen.add(key)
                                fixed=sorted({event["fixed"] for affected in vuln.get("affected",[]) if affected.get("package",{}).get("name")==name for rng in affected.get("ranges",[]) for event in rng.get("events",[]) if "fixed" in event})
                                output.append(Finding(self.name,key,f"{name}: {key}",score(group.get("max_severity")),confidence="HIGH" if version else "LOW",file_path=lp(location),description=redact_text(vuln.get("summary","") or vuln.get("details","")[:400]),remediation=("Fixed versions: "+", ".join(fixed) if fixed else ""),redacted_evidence=f"{name}=={version}",fingerprint=fingerprint(purl,key,lp(location),lp(root))))
            elif self.name=="syft":
                data=execute([binary,"scan","dir:"+str(root_arg),"-o","cyclonedx-json","-q"],{0})
                if isinstance(data,dict) and data.get("bomFormat")=="CycloneDX":
                    # Inventory is not a vulnerability finding. Store a local report artifact.
                    (raw_dir/"sbom.json").write_text(json.dumps(data,ensure_ascii=False),encoding="utf-8")
                    notes.append("SBOM components: "+str(len(data.get("components",[]))))
                    if long_target and not data.get("components"):
                        partial=True
                        notes.append("Long-path target: Syft may skip files beyond Windows MAX_PATH; SBOM may be incomplete")
                else:partial=True
            elif self.name=="zizmor":
                inputs=[p for p in files(root,lambda p:p.suffix.lower() in {".yaml",".yml"} and (".github" in p.parts and "workflows" in p.parts or p.name in {"action.yml","action.yaml"}))]
                if not inputs:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No workflow or action files",version=v),[]
                data=execute([binary,"--offline","--no-config","--no-ignores","--no-exit-codes","--strict-collection","--format","json",*[str(p) for p in inputs]],{0})
                for row in data if isinstance(data,list) else []:
                    det=row.get("determinations",{});locations=row.get("locations",[])
                    loc=next((x for x in locations if x.get("symbolic",{}).get("kind")=="Primary"),locations[0] if locations else {})
                    key=loc.get("symbolic",{}).get("key",{}).get("Local",{});con=loc.get("concrete",{})
                    line=con.get("location",{}).get("start_point",{}).get("row")
                    output.append(Finding(self.name,row.get("ident","zizmor"),row.get("desc","Workflow finding"),severity(det.get("severity")),confidence=str(det.get("confidence","MEDIUM")).upper(),file_path=lp(key.get("verbatim_path")),line=line+1 if isinstance(line,int) else None,description=redact_text(loc.get("symbolic",{}).get("annotation","")),remediation="; ".join(str(f.get("title","")) for f in row.get("fixes",[])),redacted_evidence=redact_text(con.get("feature",""))))
                notes.append("Offline audits only; online audits not covered")
            elif self.name=="hadolint":
                inputs=list(files(root,lambda p:p.name.lower()=="dockerfile" or p.name.lower()=="containerfile" or p.name.lower().startswith("dockerfile.")))
                if not inputs:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No Dockerfile",version=v),[]
                cfg=raw_dir/"hadolint-empty.yaml";cfg.write_text("{}")
                for p in inputs:
                    if time.monotonic()-start>=limit:partial=True;notes.append("Time budget exhausted");break
                    data=execute([binary,"--config",str(cfg),"--disable-ignore-pragma","--no-fail","--format","json",str(p)],{0})
                    for row in data if isinstance(data,list) else []:output.append(Finding(self.name,row.get("code","hadolint"),row.get("message","Dockerfile lint"),severity(row.get("level")),confidence="MEDIUM",file_path=lp(row.get("file") or str(p)),line=row.get("line"),description="Dockerfile lint / best-practice; not a verified vulnerability"))
                cfg.unlink(missing_ok=True)
            elif self.name=="shellcheck":
                def shell(p):
                    if p.suffix.lower() in {".sh",".bash",".ksh",".zsh"}:return True
                    if not p.suffix:
                        try:
                            with p.open("rb") as f:
                                line=f.readline(200).lower();return line.startswith(b"#!") and any(x in line for x in (b"bash",b"/sh",b" sh",b"ksh",b"zsh",b"dash"))
                        except OSError:return False
                    return False
                inputs=list(files(root,shell))
                if not inputs:return ToolRun(self.name,ToolStatus.SKIPPED,reason="No shell source files",version=v),[]
                for i in range(0,len(inputs),40):
                    if time.monotonic()-start>=limit:partial=True;notes.append("Time budget exhausted");break
                    batch=inputs[i:i+40]
                    data=execute([binary,"--norc","--format=json1",*[str(p) for p in batch]],{0,1})
                    for row in (data.get("comments",[]) if isinstance(data,dict) else []):
                        output.append(Finding(self.name,"SC"+str(row.get("code","")),row.get("message","Shell lint"),Severity.MEDIUM if row.get("code")==2077 else severity(row.get("level")),confidence="MEDIUM",file_path=lp(row.get("file")),line=row.get("line"),description="Shell lint / best-practice; not a verified vulnerability"))
                notes.append("Shell source directives may affect coverage; no external sources enabled")
                if long_target:
                    partial=True
                    notes.append("Long-path target: ShellCheck may skip files beyond Windows MAX_PATH")
        except InterruptedError:return ToolRun(self.name,ToolStatus.CANCELLED,round(time.monotonic()-start,2),len(output),reason="Cancelled",version=v),output
        return ToolRun(self.name,ToolStatus.PARTIAL if partial else ToolStatus.PASS,time.monotonic()-start,len(output),reason="; ".join(notes),version=v),output
