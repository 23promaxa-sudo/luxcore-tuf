"""One disposable exercise. Online keys never leave process memory."""
import base64,json,os,time,hashlib
from datetime import datetime,timezone,timedelta
from public_feed import Git,REPO,advance
from securesystemslib.signer import CryptoSigner
from renew import require,plan
from bundle import bundle
from urllib.error import HTTPError

c=os.environ["SCOPE"]
require(c in ("beta","stable") and os.environ["GITHUB_REF"]=="refs/heads/lab-online-1514","TEST_ONLY")
g=Git(c,os.environ.pop("LOCAL_WRITE"),REPO)
tag="lab-"+os.environ["GITHUB_RUN_ID"]+"-"+c
keys={k:CryptoSigner.generate_ed25519() for k in ("snapshot","timestamp")}
pub=json.dumps({k:[s.public_key.keyid,s.public_key.to_dict()] for k,s in keys.items()}).encode()
g.request("refs",dict(ref="refs/heads/"+tag+"-online",sha=os.environ["GITHUB_SHA"]))
base=g.base
g.base=base.removesuffix("git/")
g.request("contents/online.json",dict(message="Disposable public identities [skip ci]",branch=tag+"-online",content=base64.b64encode(pub).decode()),"PUT")
g.base=base
g.branch=tag
for _ in range(36):
    try:
        g.head()
        break
    except HTTPError as exc:
        if exc.code!=404:raise
        time.sleep(5)
else:raise RuntimeError("offline fixture not received")
parent=g.head()
tree=g.request("commits/"+parent)["tree"]["sha"]
entries={e["path"]:e for e in g.request("trees/"+tree)["tree"]}
def read(n):
    return base64.b64decode(g.request("blobs/"+entries[n]["sha"])["content"])
roots=[read("root.json")]
pin=hashlib.sha256(roots[0]).hexdigest()
now=datetime.now(timezone.utc).replace(microsecond=0)
state={"root.json":roots[0]}
initial,_=plan(state,pin,c,read("approved.json"),keys,now-timedelta(days=22))
g.commit(parent,tree,entries,initial)
_,_,_,roots,state=g.read()
updated,_=plan(state,pin,c,None,keys,now)
require(list(updated)==["2.snapshot.json","timestamp.json"],"initial renewal")
advance(g,c,pin,keys,now,lambda *_:None)
first=g.head()
advance(g,c,pin,keys,now,lambda *_:None)
require(g.head()==first,"duplicate")
_,_,_,roots,state=g.read()
require(not plan(state,pin,c,None,keys,now)[0],"readback")
print("Renewed snapshot and timestamp without new offline signature",c,first)
