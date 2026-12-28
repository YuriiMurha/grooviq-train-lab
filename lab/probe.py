"""Read-only lab probe. Never load code from a candidate, control or state ref."""
import base64
import json
import os
import re
import subprocess
import sys


def require(condition):
    if not condition:
        raise ValueError("unverified evidence")


def sha(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{40}", value))


def api(path):
    raw = subprocess.check_output(
        ["gh", "api", "repos/" + os.environ["GITHUB_REPOSITORY"] + "/" + path],
        stderr=subprocess.DEVNULL, timeout=15,
    )
    return json.loads(raw)


def tip(branch):
    ref = api("git/ref/heads/" + branch)
    require(ref["ref"] == "refs/heads/" + branch and ref["object"]["type"] == "commit")
    revision = ref["object"]["sha"]
    require(sha(revision))
    return revision


def document(revision, filename):
    # Read a complete top-level tree. A missing STOP must be proven, not inferred from a 404.
    tree = api("git/trees/" + api("git/commits/" + revision)["tree"]["sha"])
    require(tree["truncated"] is False)
    entries = {item["path"]: item for item in tree["tree"]}
    require(len(entries) == len(tree["tree"]))
    entry = entries[filename]
    require(entry["mode"] == "100644" and entry["type"] == "blob" and entry["size"] <= 8192)
    require(sha(entry["sha"]))
    blob = api("git/blobs/" + entry["sha"])
    require(blob["sha"] == entry["sha"] and blob["encoding"] == "base64")
    return json.loads(base64.b64decode(blob["content"])), "STOP" in entries


def inspect():
    require(os.environ["GITHUB_REPOSITORY_ID"] == "1515188427")
    require(os.environ["GITHUB_REF"] == "refs/heads/main")
    refs = ("main", "merge-train/control", "merge-train/state")
    before = tuple(map(tip, refs))
    require(before[0] == os.environ["GITHUB_SHA"])
    control, stop = document(before[1], "control.json")
    state, _ = document(before[2], "state.json")
    require(tuple(map(tip, refs)) == before)
    require(control["version"] == state["version"] == 1)
    if stop or control["mode"] != "hosted":
        return "STOP or inactive mode"
    if state["pending"] is not None or state["stopped"] is not None:
        return "unresolved journal"
    return "read-only probe, no writer installed"


def candidate(snapshot, merge):
    """Check a simulated, ordered test merge against a previously tested prefix."""
    require(snapshot["mode"] == "hosted" and snapshot["stop"] is False)
    require(snapshot["pending"] is None and snapshot["stopped"] is None)
    require(snapshot["enrolled"] is True and snapshot["qualified"] is True)
    require(snapshot["pin"] == snapshot["head"])
    require(snapshot["base"] == snapshot["main"])
    require(merge["parents"] == [snapshot["base"], snapshot["head"]])
    require(merge["tree"] == snapshot["tested_tree"])
    require(all(map(sha, [*merge["parents"], merge["tree"], merge["sha"]])))
    require(merge["sha"] not in merge["parents"])
    return merge["sha"]


if __name__ == "__main__":
    try:
        print("Read-only tick:", inspect())
    except Exception:
        sys.exit("Hold: lab inputs could not be verified")
