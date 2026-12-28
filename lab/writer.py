"""One isolated lab operation. No checkout, dependencies or candidate execution."""
import base64
import datetime
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

LAB = "YuriiMurha/grooviq-train-lab"
LAB_ID = 1515188427
OWNER = 69917252
ROOT = "/repos/" + LAB
CONTROL, STATE, BATCH = ("merge-train/" + name for name in ("control", "state", "batch"))
TESTED = "merge-train / tested"
REQUIRED = {"ui", "e2e", "rust (macos-latest)", "rust (windows-latest)"}
PERMISSIONS = dict(contents="write", checks="write", pull_requests="read", issues="read",
                   actions="read", administration="read", metadata="read")


class Hold(Exception):
    pass


def need(ok):
    if not ok:
        raise Hold()


def sha(value):
    need(isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value))
    return value


def number(value):
    need(type(value) is int and value > 0)
    return value


def unique(pairs):
    pairs = list(pairs)
    result = dict(pairs)
    need(len(result) == len(pairs))
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def request(token, method, path, body=None, allowed=(200,)):
    # Fixed origin, no redirects, retries, shell interpolation or API error bodies in logs.
    conn = http.client.HTTPSConnection("api.github.com", timeout=12)
    try:
        conn.request(method, path, None if body is None else encode(body), {
            "Authorization": "Bearer " + token, "User-Agent": "grooviq-isolated-train",
            "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json",
            "Accept": "application/vnd.github+json"})
        response = conn.getresponse()
        need(response.status in allowed and not response.getheader("Link"))
        raw = response.read(2_000_001)
        need(len(raw) <= 2_000_000)
        return decode(raw) if raw else None
    finally:
        conn.close()


def jwt(client, key):
    def part(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=")
    ts = int(time.time())
    unsigned = part(encode(dict(alg="RS256", typ="JWT"))) + b"." + part(
        encode(dict(iss=client, iat=ts-60, exp=ts+480)))
    # Only the unsigned claims touch a temporary file. The PEM travels on stdin.
    with tempfile.NamedTemporaryFile() as claims:
        claims.write(unsigned)
        claims.flush()
        signature = subprocess.run(
            ["/usr/bin/openssl", "dgst", "-sha256", "-sign", "/dev/stdin", claims.name],
            input=key.encode(), env={}, capture_output=True, timeout=5, check=True).stdout
    return (unsigned + b"." + part(signature)).decode()


def identity(token, app_id, installation):
    app = request(token, "GET", "/app")
    need(app["id"] == app_id and app["owner"]["id"] == OWNER and app["permissions"] == PERMISSIONS)
    installs = request(token, "GET", "/app/installations?per_page=100")
    need(len(installs) == 1)
    row = installs[0]
    need(re.fullmatch("[a-z0-9-]+", app["slug"]))
    need(row["id"] == installation and row["app_id"] == app_id and row["account"]["id"] == OWNER
         and row["target_type"] == "User" and row["suspended_at"] is None
         and row["repository_selection"] == "selected" and row["permissions"] == PERMISSIONS)
    return app["slug"]


def scope(token):
    result = request(token, "GET", "/installation/repositories?per_page=100")
    need(result["total_count"] == len(result["repositories"]) == 1)
    repo = result["repositories"][0]
    need(repo["id"] == LAB_ID and repo["full_name"] == LAB and repo["owner"]["id"] == OWNER)


def run():
    need(os.environ["GITHUB_REPOSITORY"] == LAB and os.environ["GITHUB_REPOSITORY_ID"] == str(LAB_ID)
         and os.environ["GITHUB_REF"] == "refs/heads/main" and os.environ["GITHUB_RUN_ATTEMPT"] == "1"
         and os.environ["GITHUB_EVENT_NAME"] in ("schedule", "workflow_dispatch"))
    operation = os.environ["OPERATION"]
    need(operation in ("audit", "tick", "prove-control"))
    need(os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" or operation == "tick")
    need(os.environ["IDENTITY_MATCH"] == "true")
    ids = decode(os.environ.pop("TRAIN_IDENTITY"))
    app = number(int(ids["TRAIN_APP_ID"]))
    installation = number(int(ids["TRAIN_INSTALLATION_ID"]))
    client = ids["TRAIN_CLIENT_ID"]
    need(re.fullmatch("[A-Za-z0-9]{10,64}", client))
    auth = jwt(client, os.environ.pop("TRAIN_APP_PRIVATE_KEY"))
    slug = identity(auth, app, installation)
    # No repository filter. A narrowed list could conceal an extra repository.
    issued = request(auth, "POST", f"/app/installations/{installation}/access_tokens", {}, (201,))
    token = issued["token"]
    try:
        scope(token)  # first installation-token operation
        need(issued["permissions"] == PERMISSIONS)
        train = Train(token, app, sha(os.environ["GITHUB_SHA"]))
        bot = request(token, "GET", "/users/" + slug + "%5Bbot%5D")
        need(bot["type"] == "Bot" and bot["login"] == slug + "[bot]")
        train.writer = number(bot["id"])
        return train.step(operation)
    finally:
        request(token, "DELETE", "/installation/token", allowed=(204,))


def validate_order(doc):
    need(set(doc) == {"version", "mode", "batch", "order"} and number(doc["version"]) == 1)
    need(doc["mode"] in ("off", "local", "hosted", "prove-control"))
    need(number(doc["batch"]) <= 4 and type(doc["order"]) is list)
    need(len(doc["order"]) <= doc["batch"])
    pins = {}
    for pair in doc["order"]:
        need(type(pair) is list and len(pair) == 2)
        n, h = number(pair[0]), sha(pair[1])
        need(n not in pins and h not in pins.values())
        pins[n] = h
    return list(pins.items())


def protection(rule, app):
    checks = rule["required_status_checks"]
    expected = {(name, 15368) for name in REQUIRED} | {(TESTED, app)}
    need(rule["enforce_admins"]["enabled"] is True and checks["strict"] is False
         and rule["allow_force_pushes"]["enabled"] is False and rule["allow_deletions"]["enabled"] is False)
    need(len(checks["checks"]) == len(expected)
         and {(r["context"], r["app_id"]) for r in checks["checks"]} == expected
         and set(checks["contexts"]) == REQUIRED | {TESTED})


def qualify(run, jobs, head, branch, event):
    need(run["head_sha"] == head and run["head_branch"] == branch and run["event"] == event
         and run["path"] == ".github/workflows/ci.yml" and run["workflow_id"] == 471611638
         and run["repository"]["id"] == LAB_ID and run["head_repository"]["id"] == LAB_ID)
    need(run["status"] == "completed" and run["conclusion"] == "success")
    need(len(jobs["jobs"]) == jobs["total_count"] == 4)
    need({j["name"] for j in jobs["jobs"]} == REQUIRED)
    for job in jobs["jobs"]:
        need(job["run_id"] == run["id"] and job["head_sha"] == head
             and job["run_attempt"] == run["run_attempt"] and job["status"] == "completed"
             and job["conclusion"] == "success" and number(job["runner_id"]))
        need([s["conclusion"] for s in job["steps"]
              if s["name"] == "Validate data without executing candidate code"] == ["success"])
    return [number(run["id"]), number(run["run_attempt"])]


def fixture(content):
    need(len(content) <= 256)
    value = decode(content)
    need(isinstance(value, dict) and set(value) == {"a", "b", "sum"}
         and all(type(v) is int for v in value.values()) and value["a"] + value["b"] == value["sum"])


class Train:
    def __init__(self, token, app, main):
        self.token, self.app, self.main = token, app, main
        self.start = time.monotonic()

    def get(self, path):
        return request(self.token, "GET", ROOT + ("/" + path if path else ""))

    def ref(self, name):
        # A missing ref is accepted only from a complete, successful listing.
        full = "refs/heads/" + name
        rows = self.get("git/matching-refs/heads/" + name)
        need(isinstance(rows, list) and len(rows) <= 1)
        if not rows:
            need(name == BATCH)
            return None
        need(rows[0]["ref"] == full and rows[0]["object"]["type"] == "commit")
        return sha(rows[0]["object"]["sha"])

    def commit(self, revision):
        item = self.get("git/commits/" + sha(revision))
        need(item["sha"] == revision)
        return sha(item["tree"]["sha"]), [sha(p["sha"]) for p in item["parents"]]

    def entries(self, tree):
        obj = self.get("git/trees/" + sha(tree))
        need(obj["sha"] == tree and obj["truncated"] is False)
        return unique((e["path"], e) for e in obj["tree"])

    def blob(self, entry, limit=8192):
        need(entry["mode"] == "100644" and entry["type"] == "blob" and 0 <= entry["size"] <= limit)
        raw = self.get("git/blobs/" + sha(entry["sha"]))
        need(raw["sha"] == entry["sha"] and raw["encoding"] == "base64")
        data = base64.b64decode(raw["content"].replace("\n", ""), validate=True)
        need(len(data) == entry["size"])
        return data

    def control_rule(self):
        rule = self.get("rulesets/30707937")
        need(rule["enforcement"] == "active" and rule["target"] == "branch"
             and rule["conditions"] == {"ref_name": {"include": ["refs/heads/" + CONTROL], "exclude": []}}
             and rule["bypass_actors"] == [dict(actor_id=5, actor_type="RepositoryRole", bypass_mode="always")]
             and {r["type"] for r in rule["rules"]} == {"creation", "update", "deletion"})

    def guard(self):
        need(time.monotonic() - self.start < 200)
        scope(self.token)
        self.control_rule()
        if self.mode == "hosted":
            protection(self.get("branches/main/protection"), self.app)
        need(self.ref("main") == self.main and self.ref(BATCH) == self.batch
             and self.ref(STATE) == self.state_ref and self.ref(CONTROL) == self.control)

    def write(self, path, body, method="POST", status=201):
        self.guard()
        return request(self.token, method, ROOT + "/" + path, body, (status,))

    def tree(self, base, changes):
        result = self.write("git/trees", dict(base_tree=sha(base), tree=changes))
        return sha(result["sha"])

    def new_commit(self, tree, parent, message):
        result = self.write("git/commits", dict(tree=sha(tree), parents=[sha(parent)], message=message))
        tip = sha(result["sha"])
        need(self.commit(tip) == (tree, [parent]))
        return tip

    def journal(self, state, event, receipt=None):
        # New objects are unreachable until the non-force, single-parent state update.
        # A concurrent state child cannot be overwritten by this sibling.
        need(len(self.ticks) < 128 and len(self.ledger) < 32)
        row = dict(event=event, run=number(int(os.environ["GITHUB_RUN_ID"])), main=self.main,
                   at=datetime.datetime.now(datetime.timezone.utc).isoformat())
        self.ticks.append(row)
        if receipt is not None:
            self.ledger.append(receipt)
        files = {"state.json": encode(state) + b"\n",
                 "ticks.jsonl": b"".join(encode(r) + b"\n" for r in self.ticks),
                 "ledger.jsonl": b"".join(encode(r) + b"\n" for r in self.ledger)}
        need(all(len(v) <= 65536 for v in files.values()))
        changes = [dict(path=k, mode="100644", type="blob", content=v.decode()) for k,v in files.items()]
        tree = self.tree(self.commit(self.state_ref)[0], changes)
        revision = self.new_commit(tree, self.state_ref, "Lab journal: " + event)
        self.write("git/refs/heads/" + STATE, dict(sha=revision, force=False), "PATCH", 200)
        need(self.ref(STATE) == revision)
        self.state_ref, self.state = revision, state

    def step(self, operation):
        need(self.ref("main") == self.main)
        self.control, self.state_ref, self.batch = self.ref(CONTROL), self.ref(STATE), self.ref(BATCH)
        files = self.entries(self.commit(self.control)[0])
        doc = decode(self.blob(files["control.json"]))
        self.pins = validate_order(doc)
        self.mode = doc["mode"]
        self.control_rule()
        repo = self.get("")
        need(repo["id"] == LAB_ID and repo["full_name"] == LAB and repo["default_branch"] == "main"
             and repo["allow_squash_merge"] is True and repo["allow_merge_commit"] is False
             and repo["allow_rebase_merge"] is False)
        if operation == "audit":
            return "Scope and control verified. No repository write."
        if "STOP" in files or self.mode in ("off", "local"):
            return "STOP or inactive mode"
        need(set(files) == {"control.json"})
        docs = self.entries(self.commit(self.state_ref)[0])
        need(set(docs) == {"state.json", "ticks.jsonl", "ledger.jsonl"})
        self.state = decode(self.blob(docs["state.json"], 65536))
        self.ledger, self.ticks = ([decode(line) for line in self.blob(docs[name], 65536).splitlines()]
                                   for name in ("ledger.jsonl", "ticks.jsonl"))
        need(number(self.state["version"]) == 1 and self.state["stopped"] is None)
        if self.state.get("active"):
            sha(self.state["denied"])
            need(self.state["writer"] == self.writer)
        if self.state["pending"] is not None:
            return self.reconcile()
        if operation == "prove-control":
            need(self.mode == "prove-control" and not self.pins and self.batch is None and not self.state.get("active"))
            return self.prove_control()
        if self.mode != "hosted" or not self.pins:
            return "No hosted order"
        self.guard()
        if self.batch is None:
            need(not self.state.get("active"))
            return self.build()
        active = self.state["active"]
        if len(active["landed"]) == len(self.pins):
            self.verify(active)
            need(self.batch == active["tip"])
            self.ci(self.main, "main")
            return "Complete batch and main CI verified"
        return self.land()

    def prove_control(self):
        # Opt-in, empty order only. A broken rule can move the ref, but cannot change its tree.
        twin = self.new_commit(self.commit(self.control)[0], self.control, "Lab denial probe")
        self.journal(dict(self.state, pending=dict(kind="control", expected=self.control, twin=twin)),
                     "control probe intent")
        self.guard()
        error = request(self.token, "PATCH", ROOT + "/git/refs/heads/" + CONTROL,
                        dict(sha=twin, force=False), (403, 422))
        reason = error.get("message", "")
        need(("GH013" in reason or "Repository rule violations" in reason) and self.ref(CONTROL) == self.control)
        self.journal(dict(self.state, pending=None, denied=self.control), "control denied")
        return "Control update denied by repository rule"

    def ci(self, head, branch, pr=None):
        event = "push" if pr is None else "pull_request"
        query = dict(head_sha=sha(head), event=event, per_page=100)
        if pr is None:
            query["branch"] = branch
        page = self.get("actions/workflows/ci.yml/runs?" + urlencode(query))
        if page["total_count"] == 0:
            raise Hold("waiting for CI")
        need(page["total_count"] == len(page["workflow_runs"]) == 1)
        run = page["workflow_runs"][0]
        if pr is not None:
            need([r["number"] for r in run["pull_requests"]] == [pr])
        if run["status"] != "completed":
            raise Hold("waiting for CI")
        rid = number(run["id"])
        jobs = self.get(f"actions/runs/{rid}/jobs?filter=latest&per_page=100")
        proof = qualify(run, jobs, head, branch, event)
        latest = self.get(f"actions/runs/{rid}")
        need(qualify(latest, jobs, head, branch, event) == proof)
        return proof

    def pull(self, n, h):
        pr = self.get(f"pulls/{number(n)}")
        need(pr["number"] == n and pr["state"] == "open" and pr["draft"] is False
             and pr["merged"] is False and pr["auto_merge"] is None
             and pr["base"]["ref"] == "main" and pr["base"]["repo"]["id"] == LAB_ID
             and pr["head"]["repo"]["id"] == LAB_ID and pr["head"]["sha"] == h
             and pr["head"]["ref"].startswith("fixture/")
             and "merge-train" in [label["name"] for label in pr["labels"]])
        return pr

    def layout(self, root):
        rows = self.entries(root)
        folder = rows.pop("fixtures")
        need(folder["type"] == "tree" and folder["mode"] == "040000")
        return rows, self.entries(folder["sha"])

    def additions(self, base):
        # Each pin is one direct child of the initial base adding one inert JSON fixture.
        # Compare whole trees, not a paginated file list or a candidate-generated diff.
        trusted, original = self.layout(self.commit(base)[0])
        additions = []
        seen = set(original)
        for n, head in self.pins:
            tree, parents = self.commit(head)
            need(parents == [base])
            rest, files = self.layout(tree)
            need(rest == trusted and len(files) == len(original) + 1)
            need(all(files.get(k) == v for k, v in original.items()))
            name, = set(files) - set(original)
            need(name not in seen and re.fullmatch(r"[a-z][a-z0-9-]{0,40}\.json", name))
            seen.add(name)
            need(len(seen) <= 16)
            fixture(self.blob(files[name], 256))
            additions.append((name, files[name]))
        return trusted, original, additions

    def build(self):
        need(sha(self.state["denied"]) != self.control)
        _, _, additions = self.additions(self.main)
        parent, steps = self.main, []
        for (n, h), (name, entry) in zip(self.pins, additions):
            pr = self.pull(n, h)
            self.ci(h, pr["head"]["ref"], n)
            tree = self.tree(self.commit(parent)[0], [dict(path="fixtures/" + name, type="blob",
                                                          mode="100644", sha=entry["sha"])])
            parent = self.new_commit(tree, parent, f"Test fixture #{n}")
            steps.append(dict(pr=n, head=h, commit=parent, tree=tree))
        active = dict(control=self.control, base=self.main, tip=parent, steps=steps, landed=[])
        self.verify(active)
        self.journal(dict(self.state, writer=self.writer, active=active, pending=dict(kind="batch", tip=parent)), "batch intent")
        for n, h in self.pins:
            self.pull(n, h)
        self.write("git/refs", dict(ref="refs/heads/" + BATCH, sha=parent))
        need(self.ref(BATCH) == parent)
        self.batch = parent
        self.journal(dict(self.state, pending=None), "batch published")
        return "Batch published. Waiting for fresh push CI."

    def verify(self, active):
        need(active["control"] == self.control and self.pins and len(active["steps"]) == len(self.pins))
        trusted, expected, additions = self.additions(active["base"])
        parent = landed = active["base"]
        need(len(active["landed"]) <= len(self.pins))
        for i, ((n, h), (name, entry), step) in enumerate(zip(self.pins, additions, active["steps"])):
            need((step["pr"], step["head"]) == (n, h))
            expected[name] = entry
            need(self.commit(step["commit"]) == (step["tree"], [parent]))
            need(self.layout(step["tree"]) == (trusted, expected))
            parent = step["commit"]
            if i < len(active["landed"]):
                pr, squash = active["landed"][i]
                need(pr == n and self.commit(squash) == (step["tree"], [landed]))
                self.confirm_merge(n, h, squash)
                landed = squash
        need(parent == active["tip"] and landed == self.main)

    def confirm_merge(self, n, h, squash):
        pr = self.get(f"pulls/{number(n)}")
        need(pr["merged"] is True and pr["head"]["sha"] == h and pr["base"]["ref"] == "main"
             and pr["merge_commit_sha"] == squash and pr["merged_by"]["type"] == "Bot"
             and pr["merged_by"]["id"] == self.writer)

    def evidence(self):
        active = self.state["active"]
        need(self.mode == "hosted" and self.batch == active["tip"] and self.state["stopped"] is None)
        self.verify(active)
        for n, h in self.pins[len(active["landed"]):]:
            self.pull(n, h)
        proof = self.ci(self.batch, BATCH)
        if active["landed"]:
            self.ci(self.main, "main")
        i = len(active["landed"])
        n, h = self.pins[i]
        pr = self.pull(n, h)
        member = self.ci(h, pr["head"]["ref"], n)
        merge = sha(pr["merge_commit_sha"])
        tree = active["steps"][i]["tree"]
        need(merge not in (self.main, h) and self.commit(merge) == (tree, [self.main, h]))
        # Never leave a fallback assertion on the bare head.
        need(not self.checks(h))
        return dict(pr=n, head=h, base=self.main, merge=merge, tree=tree,
                    control=self.control, batch=self.batch, proof=proof, member=member)

    def checks(self, revision):
        path = "commits/" + sha(revision) + "/check-runs?filter=all&per_page=100"
        page = self.get(path)
        need(page["total_count"] == len(page["check_runs"]))
        return [r for r in page["check_runs"] if r["name"] == TESTED]

    def confirm_check(self, proof):
        row, = self.checks(proof["merge"])
        need(row["app"]["id"] == self.app and row["head_sha"] == proof["merge"]
             and row["external_id"] == hashlib.sha256(encode(proof)).hexdigest()
             and row["status"] == "completed" and row["conclusion"] == "success")
        return number(row["id"])

    def land(self):
        proof = self.evidence()
        n, h = proof["pr"], proof["head"]
        need(not self.checks(proof["merge"]))
        self.journal(dict(self.state, pending=dict(kind="check", proof=proof)), "check intent")
        need(self.evidence() == proof)
        need(not self.checks(proof["merge"]))
        rid, attempt = proof["proof"]
        check = self.write("check-runs", dict(name=TESTED, head_sha=proof["merge"], status="completed",
            conclusion="success", external_id=hashlib.sha256(encode(proof)).hexdigest(),
            details_url=f"https://github.com/{LAB}/actions/runs/{rid}/attempts/{attempt}",
            output=dict(title="Verified fixture prefix", summary=encode(proof).decode())))
        need(self.confirm_check(proof) == number(check["id"]))
        self.journal(dict(self.state, pending=dict(kind="squash", proof=proof, check=check["id"])),
                     "squash intent")
        need(self.evidence() == proof and self.confirm_check(proof) == check["id"])
        need(self.pull(n, h)["merge_commit_sha"] == proof["merge"])
        result = self.write(f"pulls/{n}/merge", dict(sha=h, merge_method="squash"), "PUT", 200)
        need(result["merged"] is True)
        self.main = sha(result["sha"])
        return self.record(proof)

    def record(self, proof):
        active = self.state["active"]
        i = len(active["landed"])
        need(active["tip"] == self.batch and self.pins[i] == (proof["pr"], proof["head"]))
        need(self.ci(self.batch, BATCH) == proof["proof"] and proof["control"] == self.control
             and proof["batch"] == self.batch and proof["tree"] == active["steps"][i]["tree"])
        need(self.commit(proof["merge"]) == (proof["tree"], [proof["base"], proof["head"]]))
        need(self.commit(self.main) == (proof["tree"], [proof["base"]]))
        active["landed"].append([proof["pr"], self.main])
        self.verify(active)
        complete = len(active["landed"]) == len(self.pins)
        row = dict(tested_batch=self.batch, landed_tip=self.main, landed_prefix=active["landed"],
                   landed_tree=proof["tree"], tested_tree=active["steps"][-1]["tree"],
                   ci_run_id=proof["proof"][0], attempt=proof["proof"][1], match=True,
                   status="complete" if complete else "partial", evidence=proof)
        self.journal(dict(self.state, pending=None), "verified squash", row)
        return "Verified squash. Next tick requires the new main revision."

    def reconcile(self):
        # Recovery never repeats a write. Ambiguous or absent evidence requires attended repair.
        pending = self.state["pending"]
        need(self.mode == "hosted" and self.state["active"]["control"] == self.control)
        self.guard()
        if pending["kind"] == "batch" and pending["tip"] == self.batch:
            self.verify(self.state["active"])
            self.journal(dict(self.state, pending=None), "recovered batch")
            return "Recovered published batch"
        if pending["kind"] == "squash":
            proof = pending["proof"]
            need(self.confirm_check(proof) == pending["check"])
            return self.record(proof)
        raise Hold()


if __name__ == "__main__":
    try:
        print(run())
    except Hold as exc:
        if exc.args == ("waiting for CI",):
            print("Waiting for canonical CI")
        else:
            sys.exit("Hold: lab proof or policy mismatch. Inspect the protected refs.")
    except Exception:
        sys.exit("Hold: operation could not be verified. Inspect lab state before any retry.")
