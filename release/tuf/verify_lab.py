from datetime import datetime, timezone
from urllib.request import build_opener
from git_store import NoRedirect
from renew import *
from io import BytesIO
from zipfile import ZipFile
def raw(repo, ref, name):
    with build_opener(NoRedirect).open(f"https://raw.githubusercontent.com/23promaxa-sudo/{repo}/{ref}/{name}", timeout=15) as response:
        b=response.read(196609)
        require(len(b)<=196608,"size")
        return b
now=datetime.now(timezone.utc)
for channel,ref,pin in [
 ("beta","a7f49a9be20370ce2c4a019b50914a605cdb2076","eee43f42d0a7935c675aa3e1d39fb76052ae0313dee44cb01c26d56dee9ee893"),
 ("stable","aa4ea1e803b992cc70e0cfe3d22a325b7dade7e2","a56622788fce15ae096ea103c213cb30adfcec5176cbaa6bcaef8918592b608f")]:
    inbox=raw("luxiom-updates","6fc0a6451a183f14421e63bb03e92e7502030c2d",channel+"/2.targets.json")
    with ZipFile(BytesIO(raw("luxcore-tuf",ref,"current.zip"))) as z:
        require(len(z.infolist())==4 and all(i.compress_type==0 for i in z.infolist()),"zip")
        root=validate_root(z.read("1.root.json"),pin,now)
        ts=verified(root,z.read("timestamp.json"),Timestamp)
        sn=z.read("2.snapshot.json")
        ts.snapshot_meta.verify_length_and_hashes(sn)
        snap=verified(root,sn,Snapshot)
        snap.meta["targets.json"].verify_length_and_hashes(inbox)
        require(z.read("2.targets.json")==inbox,"delivery")
        t=verified(root,inbox,Targets)
        validate_targets(t,channel,now)
        require(min(ts.expires,snap.expires)>now and ts.snapshot_meta.version==snap.version==snap.meta["targets.json"].version==t.version==2,"chain")
        print(channel,"verified")
