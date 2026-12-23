from security_scanner.finding_view import Reviews, classify, issue_group, category, finding_counts, review_scope

def test_context_and_dual_severity():
    for path, expected in [(".github/workflows/test.yml","ci"),("tools/run_test.go","test"),
                           ("static/vendor/lib.js","third_party"),("doc/README.md","documentation"),
                           ("deploy/base.yml","deployment"),("/elsewhere/foo.js","unknown")]:
        assert category({"file_path":path})==expected
    row=classify({"tool":"shellcheck","rule_id":"SC2077","severity":"HIGH"},"tr")
    assert (row["engine_severity"],row["assessed_severity"],row["finding_kind"])==("HIGH","MEDIUM","software_bug")
    assert classify({"tool":"trivy","rule_id":"CVE-2026-1234","severity":"HIGH"},"en")["assessed_severity"]=="HIGH"
    assert classify({"tool":"zizmor","rule_id":"unpinned-uses","severity":"HIGH"},"en")["finding_kind"]=="hardening"

def test_variant_groups_do_not_hide_distinct_advisories():
    def row(path,cve):return {"file_path":path,"rule_id":cve}
    a=issue_group(row("js/foo-1.2.js","CVE-2026-1234"))
    assert a==issue_group(row("js/foo-1.2.min.js.map","CVE-2026-1234"))
    assert a!=issue_group(row("js/foo-1.2.min.js","CVE-2026-1235"))
    assert a!=issue_group(row("other/foo-1.2.min.js","CVE-2026-1234"))
    assert a!=issue_group(row("js/foo-1.3.min.js","CVE-2026-1234"))

def test_scoped_reviews_expire_and_stay_visible(tmp_path):
    r=Reviews(tmp_path/"sidecar.json")
    row={"id":7,"tool":"sample","rule_id":"item","severity":"HIGH","confidence":"MEDIUM","file_path":"src/a","redacted_evidence":"source A"}
    scan={"id":"sample","project_source":"workspace","findings":[row],"summary":{"raw_findings":1}}
    r.set("sample",7,"accepted_risk","Reviewed context",review_scope(row,scan))
    assert r.annotate(scan,"en")[0]["review"]["status"]=="accepted_risk"
    changed=dict(scan,findings=[dict(row,redacted_evidence="source B")])
    annotated=r.annotate(changed,"en")
    assert annotated[0]["review"]["status"]=="needs_review"
    assert finding_counts(changed,annotated)["pending"]==1
    assert r.annotate(dict(scan,id="next"),"tr")[0]["review"]["status"]=="unreviewed"
