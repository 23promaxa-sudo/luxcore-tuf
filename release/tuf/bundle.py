"""Deterministic bounded transport for TUF metadata, containing no payloads."""
from io import BytesIO
from zipfile import ZipFile, ZipInfo
from renew import parse, require, Timestamp, Snapshot

def bundle(tree, roots):
    stamp=parse(tree["timestamp.json"],Timestamp).signed
    sm=stamp.snapshot_meta
    sn=f"{sm.version}.snapshot.json"
    sm.verify_length_and_hashes(tree[sn])
    tm=parse(tree[sn],Snapshot).signed.meta["targets.json"]
    tn=f"{tm.version}.targets.json"
    tm.verify_length_and_hashes(tree[tn])
    require(1 <= len(roots) <= 61 and roots[-1] == tree["root.json"],"ROOT_HISTORY")
    out=BytesIO()
    with ZipFile(out,"w") as archive:
        for i,raw in enumerate(roots,1):
            archive.writestr(ZipInfo(f"{i}.root.json"),raw)
        for key in (tn,sn,"timestamp.json"):
            archive.writestr(ZipInfo(key),tree[key])
    require(out.tell()<=192*1024,"BUNDLE_SIZE")
    return out.getvalue()
