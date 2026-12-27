"""Offline-verifying TUF maintenance. One repository per channel.
Caller pins the current root and commits the resulting tree with CAS.
"""
import hashlib
import re
from datetime import timedelta
from tuf.api.metadata import Metadata, Root, Snapshot, Timestamp, Targets, MetaFile

DAY = timedelta(days=1)
SLOT = timedelta(hours=6)
ROLES = ("root", "targets", "snapshot", "timestamp")


def require(ok, code):
    if not ok:
        raise ValueError(code)


def parse(data, expected):
    require(0 < len(data) <= 4 << 20, "SIZE")
    m = Metadata.from_bytes(data)
    require(isinstance(m.signed, expected), "TYPE")
    return m


def verified(root, data, kind):
    m = parse(data, kind)
    root.verify_delegate(m.signed.type, m.signed_bytes, m.signatures)
    return m.signed


def signed(root, doc, signer):
    m = Metadata(doc)
    m.sign(signer)
    raw = m.to_bytes()
    verified(root, raw, type(doc))
    return raw


def identity(key):
    # Equivalent PEM encodings must not count as separate authorities.
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    public = key.keyval["public"].strip()
    if key.keytype == "ed25519":
        data = bytes.fromhex(public)
        require(len(data)==32 and key.scheme=="ed25519", "ED_PROFILE")
        return data
    require(key.keytype=="rsa" and key.scheme=="rsassa-pss-sha256", "RSA_PROFILE")
    obj = load_pem_public_key(public.encode("ascii"))
    require(isinstance(obj, RSAPublicKey) and obj.key_size >= 3072 and
            obj.public_numbers().e == 65537, "RSA_SIZE")
    return obj.public_numbers().n


def validate_root(data, pin, now):
    require(hashlib.sha256(data).hexdigest() == pin, "ROOT_PIN")
    m = parse(data, Root)
    root = m.signed
    root.verify_delegate("root", m.signed_bytes, m.signatures)
    require(root.expires > now and root.consistent_snapshot, "ROOT_EXPIRED_OR_INCONSISTENT")
    seen = set()
    for role in ROLES:
        policy = root.roles[role]
        ids = policy.keyids
        keys = {identity(root.keys[k]) for k in ids}
        require(len(keys) == len(ids) and not seen.intersection(keys), "ROLE_REUSE")
        require(1 <= policy.threshold <= len(keys), "THRESHOLD")
        if role == "root":
            require(policy.threshold >= 2 and len(keys) >= 3, "ROOT_QUORUM")
        if role in ("snapshot", "timestamp"):
            require(policy.threshold == len(ids) == 1 and root.keys[ids[0]].keytype=="ed25519", "ONLINE_THRESHOLD")
        seen.update(keys)
    return root


def rotate(previous, pin, successor, now):
    old = validate_root(previous, pin, now)
    m = parse(successor, Root)
    old.verify_delegate("root", m.signed_bytes, m.signatures)
    require(m.signed.version == old.version + 1, "ROOT_SEQUENCE")
    new_pin = hashlib.sha256(successor).hexdigest()
    validate_root(successor, new_pin, now)
    return new_pin


def validate_targets(doc, channel, now):
    require(channel in ("internal", "beta", "stable"), "CHANNEL")
    require(doc.expires > now and doc.delegations is None, "EXPIRED_OR_UNSUPPORTED_TARGETS")
    for path, target in doc.targets.items():
        match = re.fullmatch(r"(mobile|signer|vault|windows)/([a-z]+)/([a-z0-9_]+)/([1-9][0-9]{0,9})\.(apk|zip)", path)
        require(match is not None, "PATH")
        product, c, abi, build, ext = match.groups()
        require(c == channel and int(build) <= 2100000000, "SCOPE")
        require(product not in ("signer", "vault") or c == "internal", "PRIVATE")
        windows = product == "windows"
        require((ext == "zip" and abi == "x64") if windows else
                (ext == "apk" and abi in ("universal", "arm64", "x86_64")), "PLATFORM")
        require(0 < target.length <= (350 if windows else 128) << 20, "TARGET_LENGTH")
        require(set(target.hashes) == {"sha256"} and
                re.fullmatch("[a-f0-9]{64}", target.hashes["sha256"]), "HASH")


def plan(tree, pin, channel, candidate, signers, now):
    """Pure planning. Never changes the input or signs a target or root."""
    root = validate_root(tree["root.json"], pin, now)
    for r in ("snapshot", "timestamp"):
        require(signers[r].public_key.keyid in root.roles[r].keyids, "ONLINE_ID")
    old_ts = old_snap = prior = None
    if "timestamp.json" in tree:
        old_ts = verified(root, tree["timestamp.json"], Timestamp)
        sm = old_ts.snapshot_meta
        raw = tree[f"{sm.version}.snapshot.json"]
        sm.verify_length_and_hashes(raw)
        old_snap = verified(root, raw, Snapshot)
        require(old_snap.version == sm.version and set(old_snap.meta) == {"targets.json"}, "SNAPSHOT")
        tm = old_snap.meta["targets.json"]
        prior = tree[f"{tm.version}.targets.json"]
        tm.verify_length_and_hashes(prior)
        require(verified(root, prior, Targets).version == tm.version, "TARGET_VERSION")
    else:
        require(set(tree) == {"root.json"}, "LOST_TIMESTAMP")
    raw = candidate if candidate is not None else prior
    require(raw is not None, "NO_TARGETS")
    target = verified(root, raw, Targets)
    validate_targets(target, channel, now)
    changed = raw != prior
    if changed and prior is not None:
        require(target.version == tm.version + 1, "TARGET_CONFLICT")
    deadline = min(root.expires, target.expires)
    warnings = [r for r, d in (("root", root), ("targets", target)) if d.expires-now <= 30*DAY]
    writes = {}
    if changed:
        writes[f"{target.version}.targets.json"] = raw
    refresh = changed or old_snap.expires <= now + 7*DAY and old_snap.expires < deadline
    if refresh:
        v = 1 if old_snap is None else old_snap.version + 1
        meta = MetaFile.from_data(target.version, raw, ["sha256"])
        snap = Snapshot(version=v, expires=min(deadline, now+28*DAY), meta={"targets.json": meta})
        data = signed(root, snap, signers["snapshot"])
        writes[f"{v}.snapshot.json"] = data
        sm = MetaFile.from_data(v, data, ["sha256"])
    else:
        snap = old_snap
    require(snap.expires > now, "SNAPSHOT_EXPIRED")
    expiry = min(snap.expires, deadline, now + 3*DAY)
    if refresh or old_ts.expires <= now+3*DAY-SLOT and expiry > old_ts.expires:
        ts = Timestamp(version=1 if old_ts is None else old_ts.version+1,
                       expires=expiry, snapshot_meta=sm)
        writes["timestamp.json"] = signed(root, ts, signers["timestamp"])
    for name in writes:
        require(name=="timestamp.json" or name not in tree, "IMMUTABLE")
    return writes, warnings
