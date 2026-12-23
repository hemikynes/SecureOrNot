
from security_scanner.models import Finding,Severity
from security_scanner.registry import choose_tools,REGISTRY
from security_scanner.finding_view import exact_key
from security_scanner.detector import detect_project
def test_profiles_and_scope():
    l=["python","shell","javascript","dockerfile","cpp"];f=["github-actions"]
    std,_=choose_tools(l,f,True,None,False,"standard")
    assert {"osv","syft","zizmor","hadolint","shellcheck","retire","checkov","cppcheck"}<=set(std)
    assert not {"actionlint","flawfinder","sslyze","zap","nuclei"}.intersection(std)
    deep,_=choose_tools(l,f,True,None,True,"deep")
    assert {"actionlint","flawfinder"}<=set(deep) and "sslyze" not in deep
    custom,_=choose_tools(l,f,True,None,False,"custom",["actionlint"])
    assert custom==["actionlint"]
def test_detection(tmp_path):
    (tmp_path/"launch").write_text("#!/bin/sh\\necho hi\\n")
    (tmp_path/"cluster.yaml").write_text("apiVersion: v1\\nkind: Pod\\n")
    p=detect_project("fixture",tmp_path)
    assert {"shell","kubernetes"}<=set(p.languages)
def test_sca_component_difference():
    a=Finding("osv","CVE-2020-1234","a",Severity.HIGH,file_path="requirements.txt",redacted_evidence="a==1")
    b=Finding("osv","CVE-2020-1234","b",Severity.HIGH,file_path="requirements.txt",redacted_evidence="b==1")
    assert a.fingerprint!=b.fingerprint and exact_key(a.to_dict(),{})!=exact_key(b.to_dict(),{})
