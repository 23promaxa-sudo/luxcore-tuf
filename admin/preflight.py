"""Public metadata only. Stop before referencing an absent environment."""
import json,os
from urllib.request import urlopen
def read(part):
    with urlopen("https://api.github.com/repos/23promaxa-sudo/luxcore-tuf/"+part, timeout=15) as r:
        return json.load(r)
def check():
    for channel,name,number in (("beta","tuf-beta",int(os.environ["TUF_BETA_ENV_ID"])),("stable","tuf-stable",32319708012)):
        path="environments/"+name
        obj=read(path)
        policy=read(path+"/deployment-branch-policies")
        if (obj["id"]!=number or obj["name"]!=name or
            obj["deployment_branch_policy"]!={"custom_branch_policies":True,"protected_branches":False} or
            any(r["type"]!="branch_policy" for r in obj["protection_rules"]) or
            policy["total_count"]!=1 or [(b["type"],b["name"]) for b in policy["branch_policies"]]!=[("branch","main")]):
            raise RuntimeError("environment policy")
    for branch in ("main","tuf-beta","tuf-stable"):
        need={"non_fast_forward","deletion"}
        if branch=="main":need.add("pull_request")
        if need-{rule["type"] for rule in read("rules/branches/"+branch)}:
            raise RuntimeError("branch protection")
if __name__=="__main__":check()
