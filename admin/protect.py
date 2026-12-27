"""Owner-only, run manually using an authenticated GitHub CLI. No production activation."""
import json
import subprocess
import sys

repo="23promaxa-sudo/luxcore-tuf"
def api(path="", body=None, method="POST"):
    args=["gh","api","--hostname","github.com","repos/"+repo+path]
    if body is not None:
        args+=["-X",method,"--input","-"]
    raw=subprocess.check_output(args,input=None if body is None else json.dumps(body).encode())
    return json.loads(raw) if raw else None

def check(ok,reason):
    if not ok: raise SystemExit(reason)

def run(apply):
    r=api()
    check(r["id"]==1514057773 and r["default_branch"]=="main" and not r["private"],"Repository mismatch")
    rules=api("/rulesets?per_page=100")
    for title,refs,extra in [
        ("Public TUF main",["main"],[{"type":"pull_request","parameters":{
          "dismiss_stale_reviews_on_push":True,"require_code_owner_review":False,
          "require_last_push_approval":False,"required_approving_review_count":0,
          "required_review_thread_resolution":True}}]),
        ("Public TUF data",["tuf-beta","tuf-stable"],[])]:
        names=["refs/heads/"+name for name in refs]
        spec=dict(name=title,target="branch",enforcement="active",bypass_actors=[],
                  conditions={"ref_name":{"include":names,"exclude":[]}},
                  rules=[{"type":"deletion"},{"type":"non_fast_forward"}]+extra)
        found=[x for x in rules if x["name"]==title]
        if not found and apply:found=[api("/rulesets",spec)]
        check(len(found)==1,title+" missing or ambiguous")
        actual=api("/rulesets/"+str(found[0]["id"]))
        check(actual["enforcement"]=="active" and not actual.get("bypass_actors")
              and actual["conditions"]==spec["conditions"] and actual["target"]=="branch"
              and {x["type"] for x in spec["rules"]}<={x["type"] for x in actual["rules"]},title+" mismatch")
        print(title,"OK")
    check(api("/branches/main")["protected"],"main protection not effective")
    envs=api("/environments?per_page=100")["environments"]
    policy=dict(protected_branches=False,custom_branch_policies=True)
    for name in ("tuf-beta","tuf-stable"):
        path="/environments/"+name
        if not any(e["name"]==name for e in envs) and apply:
            api(path,{"deployment_branch_policy":policy},"PUT")
        check(api(path).get("deployment_branch_policy")==policy,"Existing environment needs review")
        path+="/deployment-branch-policies"
        if api(path)["total_count"]==0 and apply:
            api(path,dict(name="main",type="branch"))
        listing=api(path)
        check(listing["total_count"]==1 and all(p["name"]=="main" and p["type"]=="branch"
              for p in listing["branch_policies"]),name+" must allow only main")
        print(name,"OK")
        if name=="tuf-beta":print("TUF_BETA_ENV_ID", api("/environments/tuf-beta")["id"])

if __name__=="__main__":
    check(sys.argv[1:] in ([],["--apply"]),"usage: protect.py [--apply]")
    run(bool(sys.argv[1:]))
