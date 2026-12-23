"""Conservative SCA correlation only when ecosystem/package/version/advisory/location agree."""
import hashlib,re
from urllib.parse import unquote
from pathlib import Path
def fingerprint(purl,alias,location,workspace):
    if not purl or not alias or not location:return ""
    clean=unquote(purl.split("?")[0].split("#")[0])
    if not clean.startswith("pkg:") or "@" not in clean:return ""
    if clean.startswith("pkg:pypi/"):
        name,version=clean.rsplit("@",1);clean=re.sub("[-_.]+","-",name.split("/",1)[1].lower())
        clean="pkg:pypi/"+clean+"@"+version
    if clean.startswith("pkg:npm/"):clean=clean.lower()
    loc=str(location).replace(chr(92),"/")
    root=str(workspace).rstrip("/")+"/"
    if loc.startswith(root):loc=loc[len(root):]
    if loc.startswith("./"):loc=loc[2:]
    raw="sca|"+clean+"|"+alias.upper()+"|"+loc
    return hashlib.sha256(raw.encode()).hexdigest()[:32]
def alias(ids,default):
    cvs=sorted({x.upper() for x in ids if re.fullmatch(r"CVE-[0-9]{4}-[0-9]+",x,re.I)})
    return cvs[0] if len(cvs)==1 else default
