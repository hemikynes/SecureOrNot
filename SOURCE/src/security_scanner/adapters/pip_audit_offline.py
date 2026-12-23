"""Isolated pip-audit entry point for locally verified, exact-version PyPI replies."""
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from packaging.version import Version, InvalidVersion

if hasattr(sys.stdout,"reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8",errors="replace")

def read_regular(path, limit):
    if os.path.islink(path):
        raise ValueError("Unsupported input file")
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>limit:raise ValueError("Unsupported input file")
        raw=f.read(limit+1)
    if len(raw)>limit:raise ValueError("Input limit exceeded")
    return raw

def snapshot_entries(cache):
    manifest = json.loads(read_regular(cache / "manifest.json", 256 * 1024))
    entries = manifest["entries"]
    if not isinstance(entries, dict) or not 1 <= len(entries) <= 512:
        raise ValueError("Invalid advisory manifest")
    for pin, sha in entries.items():
        name, sep, version = pin.partition("==")
        if (not sep or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,119}", name)
            or not version or str(Version(version)) != version
            or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{64}", sha)):
            raise ValueError("Invalid advisory manifest entry")
    return entries


def snapshot_reply(cache, name, version, sha):
    raw = read_regular(cache / (sha + ".json"), 4 * 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError("Advisory checksum mismatch")
    row = json.loads(raw)
    if (re.sub(r"[-_.]+", "-", row["info"]["name"].lower()) != name
        or Version(row["info"]["version"]) != Version(version)
        or not isinstance(row.get("vulnerabilities"), list)):
        raise ValueError("Advisory identity mismatch")
    return row


def validate_snapshot(cache):
    entries = snapshot_entries(cache)
    expected = {"manifest.json"} | {f"{sha}.json" for sha in entries.values()}
    if {p.name for p in cache.iterdir()} != expected:
        raise ValueError("Unexpected advisory snapshot contents")
    if sum((cache / name).stat().st_size for name in expected) > 64 * 1024**2:
        raise ValueError("Advisory snapshot too large")
    for pin, sha in entries.items():
        name, version = pin.split("==")
        snapshot_reply(cache, name, version, sha)


def main(req,cache,work):
    from pip_audit._cli import audit
    from pip_audit._service.pypi import PyPIService
    pins={}; ambiguous=set(); unsupported=0
    for line in read_regular(req,256*1024).decode("utf-8-sig").splitlines():
        plain=re.split(r"\s+#",line.strip(),maxsplit=1)[0].strip()
        if not plain or plain.startswith("#"):continue
        m=re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9_.-]{0,119})\s*==\s*([A-Za-z0-9][A-Za-z0-9_.+!-]{0,79})",plain)
        if not m:unsupported+=1;continue
        name=re.sub(r"[-_.]+","-",m[1].lower())
        try:version=str(Version(m[2]))
        except InvalidVersion:unsupported+=1;continue
        if name in pins and pins[name]!=version:ambiguous.add(name)
        pins[name]=version
    if len(pins)>512:raise ValueError("Too many pins")
    for name in ambiguous:pins.pop(name)
    unsupported+=len(ambiguous)
    try:
        entries = snapshot_entries(cache)
    except FileNotFoundError:
        entries = {}
    replies = {}
    covered = {}
    for name, version in sorted(pins.items()):
        sha = entries.get(f"{name}=={version}")
        if sha:
            replies[f"https://pypi.org/pypi/{name}/{version}/json"] = snapshot_reply(cache, name, version, sha)
            covered[name] = version

    class Reply:
        def __init__(self,data):self.data=data
        def raise_for_status(self):pass
        def json(self):return self.data
    class OfflineSession:
        def get(self,url,timeout=None):
            if url not in replies:raise ValueError("Advisory not present in offline snapshot")
            return Reply(replies[url])
    def offline(self,*args,**kwargs):
        self.session=OfflineSession(); self.timeout=1

    result={"dependencies":[],"covered":len(covered),"missing":len(pins)-len(covered),"unsupported":unsupported}
    if covered:
        PyPIService.__init__=offline
        clean=work/"pinned.txt";clean.write_text("".join(f"{k}=={v}\n" for k,v in covered.items()))
        cli_out=work/"cli.json"
        sys.argv=["pip-audit","--vulnerability-service","pypi","--no-deps","--disable-pip","--format","json","-r",str(clean),"-o",str(cli_out)]
        try:rc=audit() or 0
        except SystemExit as e:rc=e.code or 0
        if rc not in (0,1):raise ValueError("pip-audit did not finish")
        deps=json.loads(read_regular(cli_out,32*1024*1024))["dependencies"]
        actual={re.sub(r"[-_.]+","-",d["name"].lower()):str(Version(d["version"])) for d in deps if not d.get("skip_reason")}
        if actual!=covered or len(deps)!=len(covered):raise ValueError("Incomplete pip-audit response")
        result["dependencies"]=deps
    print(json.dumps(result,ensure_ascii=False))

if __name__=="__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--validate":
        validate_snapshot(Path(sys.argv[2]))
    else:
        main(*(Path(x) for x in sys.argv[1:]))
