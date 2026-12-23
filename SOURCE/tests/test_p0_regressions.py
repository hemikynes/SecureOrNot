import pytest
from security_scanner.registry import choose_tools
from security_scanner.models import Finding, Severity
from security_scanner.db import deduplicate_findings
from security_scanner.finding_view import category, Reviews
from security_scanner.updates import Manager, operation_lock, Busy

def test_registry_specialized_languages():
    for language in ("go","java","kotlin","csharp","php","ruby","rust","typescript","terraform","dockerfile"):
        selected,_=choose_tools([language],[],False,None,False)
        assert "semgrep" in selected and "bandit" not in selected
    selected,_=choose_tools(["python"],[],True,None,True,"deep")
    assert "pip_audit" in selected and "zap" not in selected
    # Offline pip-audit stays optional: not selected unless optional engines are enabled.
    selected_plain,_=choose_tools(["python"],[],True,None,False,"deep")
    assert "pip_audit" not in selected_plain and "zap" not in selected_plain
    # Quick profile never includes optional pip-audit even when the flag is set.
    selected_quick,_=choose_tools(["python"],[],True,None,True,"quick")
    assert "pip_audit" not in selected_quick

def test_same_cwe_different_rules_not_merged():
    a=Finding("semgrep","rule1","a",Severity.HIGH,cwe="CWE-79",file_path="a.py",line=1)
    b=Finding("semgrep","rule2","b",Severity.HIGH,cwe="CWE-79",file_path="a.py",line=1)
    assert len(deduplicate_findings([a,b]))==2

def test_test_code_and_review_visibility(tmp_path):
    assert category({"file_path":"src/foo.test.ts"})=="test"
    review=Reviews(tmp_path/"reviews.json")
    scan={"id":"sample","findings":[{"id":2,"title":"Example","file_path":"tests/example.py"}]}
    review.set("sample",2,"false_positive","Test fixture")
    assert len(review.annotate(scan,"tr"))==1
    assert review.annotate(scan,"en")[0]["review"]["status"]=="false_positive"

def test_update_lock_and_invalid_digest(tmp_path):
    manager=Manager(tmp_path)
    archive=tmp_path/"bad.bin";archive.write_bytes(b"test")
    with operation_lock(tmp_path):
        with pytest.raises(Busy):manager.install_native("gitleaks",archive,"8.30.1","0"*64)
    with pytest.raises(ValueError):manager.install_native("gitleaks",archive,"8.30.1","0"*64)
    assert not (tmp_path/"managed/gitleaks/active").exists()

def test_missing_coverage_is_not_resolution(tmp_path):
    from security_scanner.db import ScannerDB
    from security_scanner.models import ProjectProfile, ToolRun, ToolStatus
    db=ScannerDB(tmp_path/"db.sqlite")
    profile=ProjectProfile(source="project",workspace_path=str(tmp_path/"project"))
    first=Finding("bandit","B101","a",Severity.LOW,file_path="a.py",line=1)
    snap={"fingerprint_schema":2,"scan_profile":"standard","engine_snapshot":{"bandit":{"version":"1"}}}
    db.create_scan("old",profile,"2026-12-18T00:00:00Z")
    db.finish_scan("old","COMPLETED","2026-12-18T00:00:01Z",1,[ToolRun("bandit",ToolStatus.PASS)],[first],snap)
    db.create_scan("new",profile,"2026-12-19T00:00:00Z")
    db.finish_scan("new","COMPLETED","2026-12-19T00:00:01Z",1,[ToolRun("bandit",ToolStatus.SKIPPED)],[],snap)
    diff=db.compare_with_previous("new")
    assert len(diff["unassessed"])==1 and len(diff["resolved"])==0
