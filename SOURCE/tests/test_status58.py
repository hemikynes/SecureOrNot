import pytest
from security_scanner.orchestrator import scan_outcome
from security_scanner.reporting import render_html_report
from security_scanner.models import ToolRun,ToolStatus

@pytest.mark.parametrize("statuses,selected,cancelled,expected",[
    (["PASS","SKIPPED"],["first"],False,"COMPLETED"),
    (["PASS","FAILED"],["first","second"],False,"PARTIAL"),
    (["PASS","PARTIAL"],["first","second"],False,"PARTIAL"),
    (["FAILED","FAILED"],["first","second"],False,"FAILED"),
    (["PASS","UNSUPPORTED"],["first","second"],False,"PARTIAL"),
    (["PASS","SKIPPED"],["first","second"],False,"PARTIAL"),
    (["PASS"],["first","second"],False,"PARTIAL"),
    (["PASS"],["first"],True,"CANCELLED"),
    ([],[],False,"PARTIAL"),
])
def test_incomplete_coverage_is_not_success(statuses,selected,cancelled,expected):
    runs=[ToolRun(name,ToolStatus(status)) for name,status in zip(["first","second"],statuses)]
    assert scan_outcome(runs,selected,cancelled)==expected

def test_standalone_report_colours_partial():
    out=render_html_report({"status":"PARTIAL","project_source":"Test","findings":[],"tool_runs":[]},{},"tr")
    assert 'class="badge bg-yellow-lt text-yellow">Kısmi</span>' in out
