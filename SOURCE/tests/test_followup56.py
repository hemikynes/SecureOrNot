
from security_scanner.registry import choose_tools
def test_four_profiles_scope():
    l=["python","go","shell","cpp","dockerfile"]
    f=["github-actions"]
    quick,_=choose_tools(l,f,True,None,False,"quick")
    std,_=choose_tools(l,f,True,None,False,"standard")
    deep,_=choose_tools(l,f,True,None,True,"deep")
    custom,_=choose_tools(l,f,True,None,False,"custom",["gosec"])
    empty,_=choose_tools(l,f,True,None,False,"custom",[])
    assert set(quick)<set(std)<set(deep)
    assert custom==["gosec"] and not empty
    assert "gosec" in std and "gosec" not in quick
    assert {"actionlint","flawfinder"}<=set(deep)-set(std)
