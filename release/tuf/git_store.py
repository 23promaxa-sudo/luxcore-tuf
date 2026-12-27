"""GitHub Git Data API. Never checks out or executes delivery data."""
import base64
import json
import os
import re
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner
from renew import require, parse, Timestamp, Snapshot, Root

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None

class Git:
    def __init__(self, channel, token, repository):
        require(channel in ("stable","beta","internal"), "CHANNEL")
        self.branch = "tuf-"+channel
        require(re.fullmatch(r"[a-z0-9-]+/[a-z0-9-]+", repository), "REPO")
        self.base = "https://api.github.com/repos/"+repository+"/git/"
        self.token = token

    def request(self, path, payload=None, method=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(self.base+path, data, {
            "Authorization":"Bearer "+self.token, "Content-Type":"application/json",
            "X-GitHub-Api-Version":"2022-11-28"}, method=method)
        with urllib.request.build_opener(NoRedirect).open(req, timeout=20) as res:
            data = res.read(8*1024*1024+1)
            require(len(data)<=8*1024*1024,"RESPONSE_LIMIT")
            return json.loads(data)

    def head(self):
        ref = self.request("ref/heads/"+self.branch)
        require(ref["ref"]=="refs/heads/"+self.branch, "REF")
        return oid(ref["object"]["sha"])

    def read(self, genesis=None):
        parent = self.head()
        tree = oid(self.request("commits/"+parent)["tree"]["sha"])
        listing = self.request("trees/"+tree)
        require(not listing.get("truncated",True), "TREE_LIMIT")
        entries = {item["path"]:item for item in listing["tree"]}
        def blob(name):
            item=entries[name]
            require(item["mode"]=="100644" and 0<item["size"]<=4<<20,"BLOB")
            raw=self.request("blobs/"+oid(item["sha"]))
            require(raw["encoding"]=="base64","ENCODING")
            return base64.b64decode(raw["content"].replace("\n",""),validate=True)
        if genesis is not None:
            require(genesis==parent and set(entries)=={"root.json","approved.json"}, "GENESIS_REF")
            return parent, tree, entries, [blob("root.json")], blob("approved.json")
        ts=blob("timestamp.json")
        sn=str(parse(ts,Timestamp).signed.snapshot_meta.version)+".snapshot.json"
        snapshot=blob(sn)
        tn=str(parse(snapshot,Snapshot).signed.meta["targets.json"].version)+".targets.json"
        current=blob("root.json")
        number=parse(current,Root).signed.version
        require(1<=number<=61,"ROOT_HISTORY")
        roots=[blob(f"{i}.root.json") for i in range(1,number)]+[current]
        return parent, tree, entries, roots, {"root.json":current,"timestamp.json":ts,
                                     sn:snapshot,tn:blob(tn)}

    def commit(self,parent,tree,entries,writes):
        if not writes:
            return parent
        require(list(writes)[-1]=="timestamp.json","ORDER")
        changes=[]
        for name,data in writes.items():
            require(name in ("current.zip","timestamp.json") or
                    (name not in entries and re.fullmatch(r"[1-9][0-9]*\.(snapshot|targets)\.json",name)),
                    "IMMUTABLE")
            sha=oid(self.request("blobs",{"encoding":"base64",
                     "content":base64.b64encode(data).decode()})["sha"])
            changes.append(dict(path=name,mode="100644",type="blob",sha=sha))
        new_tree=oid(self.request("trees",dict(base_tree=tree,tree=changes))["sha"])
        commit=oid(self.request("commits",dict(message="Refresh signed metadata [skip ci]",
                   tree=new_tree,parents=[parent]))["sha"])
        require(self.head()==parent,"CONFLICT")
        try:
            self.request("refs/heads/"+self.branch,dict(sha=commit,force=False),"PATCH")
        except OSError:
            if self.head()!=commit:
                raise
        require(self.head()==commit,"UNCONFIRMED")
        return commit

def oid(s):
    require(re.fullmatch("[a-f0-9]{40}",s),"OID")
    return s

def load_signers(prefix):
    signers={}
    for role in ("snapshot","timestamp"):
        seed=base64.b64decode(os.environ.pop(prefix+role.upper()),validate=True)
        signers[role]=CryptoSigner(Ed25519PrivateKey.from_private_bytes(seed))
    return signers
