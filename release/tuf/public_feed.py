"""Public channels only. No private checkout, dispatch payload or cross-repo credential."""
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from git_store import Git, NoRedirect, load_signers
from renew import plan, require, validate_root, verified, Targets
from bundle import bundle

REPO = "23promaxa-sudo/luxcore-tuf"


def endpoint(channel, version):
    require(channel in ("beta", "stable") and 0 < version <= 2147483647, "PUBLIC_SCOPE")
    return ("https://raw.githubusercontent.com/23promaxa-sudo/luxiom-updates/"
            f"tuf-inbox/{channel}/{version}.targets.json")


def read_next(channel, version):
    url = endpoint(channel, version)
    try:
        with urllib.request.build_opener(NoRedirect).open(url, timeout=15) as response:
            require(response.status == 200, "TARGET_SOURCE")
            data = response.read(131073)
            require(0 < len(data) <= 131072, "TARGET_SIZE")
            return data
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise


def advance(git, channel, pin, signers, now, fetch=read_next):
    require(channel in ("beta", "stable"), "PUBLIC_SCOPE")
    parent, tree, entries, roots, state = git.read()
    # Authenticate the existing chain before selecting its exact successor.
    root = validate_root(state["root.json"], pin, now)
    prior, = [v for k,v in state.items() if k.endswith(".targets.json")]
    active = verified(root, prior, Targets).expires > now
    if active:
        delta, warnings = plan(state, pin, channel, None, signers, now)
    version, = [int(n.split(".")[0]) for n in state if n.endswith(".targets.json")]
    rejected = False
    try:
        candidate = fetch(channel, version+1)
        require(active or candidate is not None, "EXPIRED_TARGETS")
        if candidate is not None:
            proposed, alerts = plan(state, pin, channel, candidate, signers, now)
            require(f"{version+1}.targets.json" in proposed, "REPLAY")
            bundle(state | proposed, roots)
            delta, warnings = proposed, alerts
    except Exception:
        # A poisoned inbox must not prevent renewal of the last valid chain.
        if not active:
            raise
        rejected = True
    if delta:
        packed = bundle(state | delta, roots)
        stamp = delta.pop("timestamp.json")
        delta.update({"current.zip":packed, "timestamp.json":stamp})
    head = git.commit(parent, tree, entries, delta)
    print(channel, head, len(delta))
    for role in warnings:
        print("::warning::"+role+" expires within 30 days")
    require(not rejected, "INBOX_FAILED")
    require(not warnings, "OWNER_RENEWAL")


def initialize(git, channel, pin, signers, now, expected_head):
    endpoint(channel,1)
    require(git.branch=="tuf-"+channel and len(expected_head)==40,"GENESIS_BRANCH")
    parent,tree,entries,roots,approved=git.read(genesis=expected_head)
    root=validate_root(roots[0],pin,now)
    initial=verified(root,approved,Targets)
    require(root.version==initial.version==1 and not initial.targets,"GENESIS_CONTENT")
    state={"root.json":roots[0]}
    writes,warnings=plan(state,pin,channel,approved,signers,now)
    require(not warnings,"OWNER_RENEWAL")
    packed=bundle(state|writes,roots)
    stamp=writes.pop("timestamp.json")
    writes.update({"current.zip":packed,"timestamp.json":stamp})
    return git.commit(parent,tree,entries,writes)


if __name__ == "__main__":
    try:
        channel = sys.argv[1]
        endpoint(channel, 1)
        require(os.environ["GITHUB_REPOSITORY"] == REPO and
                os.environ["GITHUB_REF"] == "refs/heads/main" and
                os.environ["GITHUB_REF_PROTECTED"] == "true" and
                os.environ["GITHUB_EVENT_NAME"] in ("schedule","workflow_dispatch"), "CONTEXT")
        git = Git(channel, os.environ.pop("LOCAL_WRITE"), repository=REPO)
        args=(git,channel,os.environ["ROOT_PIN"],load_signers("ONLINE_"),
              datetime.now(timezone.utc).replace(microsecond=0))
        bootstrap=os.environ.get("GENESIS_HEAD","")
        if bootstrap:
            require(os.environ["GITHUB_EVENT_NAME"]=="workflow_dispatch","GENESIS_MANUAL")
            print(channel,initialize(*args,bootstrap))
        else:
            advance(*args)
    except Exception as exc:
        print("::error::Public metadata maintenance failed",type(exc).__name__)
        sys.exit(1)
