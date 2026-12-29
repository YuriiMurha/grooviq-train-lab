"""One isolated lab operation. No checkout, dependencies or candidate execution."""
import base64
import datetime
import hashlib
import http.client
import json
import os
import re
import signal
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
    """Only fixed diagnostics, never exception strings from GitHub or candidate data."""


class Refused(Hold):
    def __init__(self, status, operation):
        self.status = status
        super().__init__(f"{operation} refused {status}")


class Waiting(Exception):
    pass


def need(ok):
    if not ok:
        frame = sys._getframe(1)
        raise Hold(f"{frame.f_code.co_name} line {frame.f_lineno}")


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


class Transport:
    """One run per process. Bound reads, writes and final verification alike."""

    def __init__(self):
        self.reader = None
        self.reads = 0
        self.read_time = 0.0
        self.slowest_write = 0.0
        self.started = time.monotonic()
        self.deadline = self.started + 195

    def close(self):
        if self.reader is not None:
            self.reader.close()
            self.reader = None

    def reserve(self, calls, writes):
        # Writes open fresh sockets. The token POST is our first sample.
        read = max(0.65, self.read_time / max(1, self.reads))
        budget = (calls - writes) * read + writes * max(3.0, self.slowest_write)
        if time.monotonic() + budget + 10 >= self.deadline:
            raise Hold("insufficient sequence time")


transport = Transport()


# README, Manual permission trial. Match every label in at least one group per probe.
BOUNDARY_REASONS = {
    "main": ({"protected branch"}, {"pull request"}, {"status check"}),
    "state": ({"rule violations"}, {"force push"}),
    "workflow ref": ({"permission", "workflow"},),
    "workflow PR": ({"permission", "workflow"},),
}


def boundary_reason(message, target):
    # Return only constant labels. Never include remote text, paths or identifiers.
    words = message.lower().replace("-", " ")
    labels = [word for word in ("protected branch", "rule violations", "force push",
                                "pull request", "status check", "permission", "fast forward",
                                "not mergeable", "not accessible", "abuse", "does not exist", "was modified")
              if re.search(rf"\b{word}s?\b", words)]
    if target in ("write", "merge") and re.search(
            rf"""(?:^|[\s'"`])\.github/workflows/lab-{target}\.yml(?=$|[\s'"`,:])""", message):
        labels.append("workflow")
    return labels


def request(token, method, path, body=None, allowed=(200,), *, operation=None, denial=None):
    # Never follow redirects or replay a request. Only GETs share a socket.
    revoke = (method, path) == ("DELETE", "/installation/token")
    start = time.monotonic()
    remaining = 10 if revoke else transport.deadline - start
    if remaining <= 0:
        raise Hold("request deadline")
    timeout = min(12, remaining)
    reading = method == "GET"
    if operation is None:
        operation = "read" if reading else "authentication"
    conn = transport.reader if reading else None
    if conn is None:
        conn = http.client.HTTPSConnection("api.github.com", timeout=timeout)
    else:
        conn.timeout = timeout
        if conn.sock is not None:
            conn.sock.settimeout(timeout)
    reuse = False
    try:
        conn.request(method, path, None if body is None else encode(body), {
            "Authorization": "Bearer " + token, "User-Agent": "grooviq-isolated-train",
            "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json",
            "Accept": "application/vnd.github+json"})
        response = conn.getresponse()
        if denial is not None and 200 <= response.status < 300:
            raise Hold("boundary probe accepted")
        if 400 <= response.status < 500:
            if response.status not in allowed:
                raise Refused(response.status, operation)
            # Only denial probes expect a rule refusal. Never surface the body.
            raw = response.read(65537)
            try:
                message = decode(raw).get("message", "")
            except (ValueError, AttributeError):
                message = ""
            if denial is not None:
                # Truncation can hide a rate limit. Other unknown wording is for operator review.
                need(len(raw) <= 65536)
                if not isinstance(message, str):
                    message = ""
                if response.status == 403 and ("rate limit" in message.lower() or b"rate limit" in raw.lower()
                                               or response.getheader("Retry-After")
                                               or response.getheader("X-RateLimit-Remaining") == "0"):
                    raise Hold("rate limit during boundary probe")
                return response.status, boundary_reason(message, denial)
            if not isinstance(message, str) or not ("GH013" in message or "Repository rule violations" in message):
                raise Refused(response.status, operation)
            return None
        if response.status >= 500:
            raise Hold("server error, inspect pending operation")
        need(response.status in allowed and not response.getheader("Link"))
        raw = response.read(2_000_001)
        need(len(raw) <= 2_000_000)
        result = decode(raw) if raw else None
        reuse = reading and not response.will_close
        return result
    finally:
        duration = time.monotonic() - start
        if reading:
            transport.reads += 1
            transport.read_time += duration
        else:
            transport.slowest_write = max(transport.slowest_write, duration)
        if reuse:
            transport.reader = conn
        else:
            conn.close()
            if reading:
                transport.reader = None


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
    need(operation in ("audit", "tick", "prove-control", "prove-boundaries"))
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
        signal.setitimer(signal.ITIMER_REAL, 0)
        try:
            request(token, "DELETE", "/installation/token", allowed=(204,))
        except Exception:
            print("::warning::Token revocation unconfirmed. Treat the token as live until expiry.", file=sys.stderr)


def validate_order(doc):
    need(set(doc) == {"version", "mode", "batch", "order"} and number(doc["version"]) == 1)
    need(doc["mode"] in ("off", "local", "hosted", "prove-control", "prove-boundaries"))
    need(number(doc["batch"]) <= 4 and type(doc["order"]) is list)
    need(len(doc["order"]) <= doc["batch"])
    pins = {}
    for pair in doc["order"]:
        need(type(pair) is list and len(pair) == 2)
        n, h = number(pair[0]), sha(pair[1])
        need(n not in pins and h not in pins.values())
        pins[n] = h
    return list(pins.items())


def protection(rule, app, *, before_binding=False):
    reviews = rule["required_pull_request_reviews"]
    # Personal repositories omit this organization-only field when empty.
    bypass = reviews.get("bypass_pull_request_allowances", {})
    need(type(reviews["required_approving_review_count"]) is int
         and reviews["required_approving_review_count"] == 0)
    need(isinstance(bypass, dict) and set(bypass) <= {"users", "teams", "apps"}
         and all(value == [] for value in bypass.values()))
    checks = rule["required_status_checks"]
    expected = {(name, 15368) for name in REQUIRED}
    if not before_binding:
        expected.add((TESTED, app))
    need(rule["enforce_admins"]["enabled"] is True and checks["strict"] is False
         and rule["allow_force_pushes"]["enabled"] is False and rule["allow_deletions"]["enabled"] is False)
    need(len(checks["checks"]) == len(expected)
         and {(r["context"], r["app_id"]) for r in checks["checks"]} == expected
         and set(checks["contexts"]) == {name for name, _ in expected})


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


# Neither fixture has an executable job or any reference to secrets.
PROBE_BRANCH = "fixture/permission-write"
PROBE_PR = "fixture/permission-merge"
INERT = "on: workflow_dispatch\npermissions: {}\njobs:\n  inert:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: 'true'\n"


class Train:
    def __init__(self, token, app, main):
        self.token, self.app, self.main = token, app, main
        self.objects = {}

    def object(self, kind, revision):
        key = (kind, sha(revision))
        if key not in self.objects:
            result = self.get("git/" + kind + "/" + revision)
            need(result["sha"] == revision)
            self.objects[key] = result
        return self.objects[key]

    def get(self, path):
        return request(self.token, "GET", ROOT + ("/" + path if path else ""))

    def ref(self, name):
        # A missing ref is accepted only from a complete, successful listing.
        full = "refs/heads/" + name
        rows = self.get("git/matching-refs/heads/" + name)
        need(isinstance(rows, list))
        rows = [row for row in rows if row["ref"] == full]
        need(len(rows) <= 1)
        if not rows:
            need(name == BATCH)
            return None
        need(rows[0]["object"]["type"] == "commit")
        return sha(rows[0]["object"]["sha"])

    def commit(self, revision):
        item = self.object("commits", revision)
        return sha(item["tree"]["sha"]), [sha(p["sha"]) for p in item["parents"]]

    def entries(self, tree):
        obj = self.object("trees", tree)
        need(obj["truncated"] is False)
        return unique((e["path"], e) for e in obj["tree"])

    def blob(self, entry, limit=8192):
        need(entry["mode"] == "100644" and entry["type"] == "blob" and 0 <= entry["size"] <= limit)
        raw = self.object("blobs", entry["sha"])
        need(raw["encoding"] == "base64")
        data = base64.b64decode(raw["content"].replace("\n", ""), validate=True)
        need(len(data) == entry["size"])
        return data

    def control_rule(self, *, audit=False):
        for path, ref, expected in (
            ("rulesets/30707937", CONTROL, {"creation", "update", "deletion"}),
            ("rulesets/30742556", STATE, {"non_fast_forward", "deletion"}),
        ):
            rule = self.get(path)
            if audit:
                print(ref, "bypass list visible" if "bypass_actors" in rule else "bypass list hidden",
                      "bypass verdict present" if "current_user_can_bypass" in rule else "bypass verdict missing")
            need(rule.get("current_user_can_bypass") == "never")
            if "bypass_actors" in rule:
                need(rule["bypass_actors"] == [dict(actor_id=5, actor_type="RepositoryRole", bypass_mode="always")])
            need(rule["enforcement"] == "active" and rule["target"] == "branch"
                 and rule["conditions"] == {"ref_name": {"include": ["refs/heads/" + ref], "exclude": []}}
                 and {r["type"] for r in rule["rules"]} == expected)

    def guard(self):
        scope(self.token)
        self.control_rule()
        if self.mode == "hosted":
            protection(self.get("branches/main/protection"), self.app)
        elif self.mode == "prove-boundaries":
            protection(self.get("branches/main/protection"), self.app, before_binding=True)
        need(self.ref("main") == self.main and self.ref(BATCH) == self.batch
             and self.ref(STATE) == self.state_ref and self.ref(CONTROL) == self.control)

    def write(self, path, body, method="POST", status=201):
        self.guard()
        return request(self.token, method, ROOT + "/" + path, body, (status,), operation="object or journal write")

    def publish(self, path, body, method="POST", allowed=(201,)):
        # A refused business write and a lost reply have different recovery rules.
        # Reads and state writes never enter this exception handler.
        self.guard()
        try:
            return request(self.token, method, ROOT + "/" + path, body, allowed, operation="business write")
        except Refused as exc:
            reason = f"refused {exc.status}"
            stopped = dict(reason=reason, intent=self.state["pending"])
            self.journal(dict(self.state, pending=None, stopped=stopped), reason)
            raise

    def reserve(self, rows, calls, writes, *, receipt=False):
        # No sequence starts unless its last receipt and all intent rows fit.
        if len(self.ticks) + rows > 128 or len(self.ledger) + int(receipt) > 32:
            raise Hold("journal capacity")
        # Fixed schemas for new rows, including at most four full pins per ledger entry.
        if (len(encode(self.state)) + 8192 > 65536
                or sum(len(encode(r)) + 1 for r in self.ticks) + 256 * rows > 65536
                or sum(len(encode(r)) + 1 for r in self.ledger) + 4096 * int(receipt) > 65536):
            raise Hold("journal size")
        transport.reserve(calls, writes)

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
        need(len(self.ticks) < 128 and (receipt is None or len(self.ledger) < 32))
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
        self.control_rule(audit=operation == "audit")
        repo = self.get("")
        need(repo["id"] == LAB_ID and repo["full_name"] == LAB and repo["default_branch"] == "main"
             and repo["allow_squash_merge"] is True and repo["allow_merge_commit"] is False
             and repo["allow_rebase_merge"] is False)
        docs = self.entries(self.commit(self.state_ref)[0])
        need(set(docs) == {"state.json", "ticks.jsonl", "ledger.jsonl"})
        self.state = decode(self.blob(docs["state.json"], 65536))
        need(number(self.state["version"]) == 1)
        if operation == "prove-boundaries":
            need(self.mode == operation and "STOP" not in files)
        if "STOP" in files or self.mode in ("off", "local") or operation == "audit":
            result = "Audit complete. No repository write." if operation == "audit" else "STOP or inactive mode"
            for label in ("pending", "stopped"):
                item = self.state[label]
                if item is not None:
                    intent = item.get("intent") if label == "stopped" and isinstance(item, dict) else item
                    kind = intent.get("kind") if isinstance(intent, dict) else None
                    if kind not in ("check", "batch", "squash", "control", "boundaries"):
                        kind = "unknown"
                    result += f" | {label} {kind}"
            return result
        need(set(files) == {"control.json"})
        self.ledger, self.ticks = ([decode(line) for line in self.blob(docs[name], 65536).splitlines()]
                                   for name in ("ledger.jsonl", "ticks.jsonl"))
        if self.state["stopped"] is not None:
            raise Hold("stopped journal, inspect last refusal")
        if operation == "prove-boundaries" or self.mode == "prove-boundaries":
            need(operation == self.mode == "prove-boundaries")
            try:
                return self.prove_boundaries()
            except Waiting:
                raise Hold("boundary CI unconfirmed, stop and inspect the journal") from None
        if self.state.get("active"):
            sha(self.state["denied"])
            need(self.state["writer"] == self.writer)
        if self.state["pending"] is not None:
            need(self.state["pending"]["kind"] != "boundaries")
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

    def workflow_fixture(self, root, changed):
        # Strip just the expected path. Compare all other entries at every level.
        rest = []
        for name in (".github", "workflows"):
            rows = self.entries(root)
            folder = rows.pop(name)
            need(folder["type"] == "tree" and folder["mode"] == "040000")
            rest.append(rows)
            root = folder["sha"]
        files = self.entries(root)
        if changed:
            name = "lab-" + changed + ".yml"
            need(self.blob(files.pop(name)) == (f"name: lab-{changed}\n" + INERT).encode())
        need("lab-write.yml" not in files and "lab-merge.yml" not in files)
        return rest, files

    def boundary_pr(self, n, head):
        pr = self.get(f"pulls/{n}")
        need(pr["number"] == n and pr["state"] == "open" and pr["draft"] is False
             and pr["merged"] is False and pr["auto_merge"] is None
             and pr["base"]["repo"]["id"] == pr["head"]["repo"]["id"] == LAB_ID
             and pr["base"]["ref"] == "main" and pr["base"]["sha"] == self.main
             and pr["head"]["ref"] == PROBE_PR and pr["head"]["sha"] == head
             and pr["mergeable"] is True and pr["mergeable_state"] == "clean"
             and not any(label["name"] == "merge-train" for label in pr["labels"]))
        need(self.ref(PROBE_PR) == head and self.ref(PROBE_BRANCH) == self.main)

    def prove_boundaries(self):
        # One manual trial, before the fifth check is bound. Never run this from tick.
        need(self.batch is None and len(self.pins) == 1 and not self.ledger)
        need(self.ticks and self.ticks[-1]["event"] == "control denied"
             and self.ticks[-1]["main"] == self.main)
        need(set(self.state) == {"version", "denied", "pending", "stopped"}
             and self.state["pending"] is None and self.state["stopped"] is None
             and sha(self.state["denied"]) != self.control)
        n, head = self.pins[0]
        self.guard()
        self.boundary_pr(n, head)
        root = self.commit(self.main)[0]
        trusted = self.workflow_fixture(root, None)
        tree, parents = self.commit(head)
        need(parents == [self.main] and self.workflow_fixture(tree, "merge") == trusted)
        proof = self.ci(head, PROBE_PR, n)
        # Two journal advances, four object writes and four expected refusals.
        self.reserve(2, 180, 14)
        prior = self.state_ref
        intent = dict(kind="boundaries", control=self.control, main=self.main, pr=n, head=head, proof=proof)
        self.journal(dict(self.state, pending=intent), "boundary probe intent")

        proven = set()

        def denied(label, method, path, payload, reason):
            self.boundary_pr(n, head)
            self.guard()
            allowed = (403, 405, 422) + ((409,) if reason == "main" else ())
            status, evidence = request(self.token, method, ROOT + "/" + path, payload, allowed,
                                       operation="boundary probe", denial=reason)
            # Verify the actual target before reporting even an unfamiliar refusal.
            if reason in ("main", "state"):
                ref, expected = ("main", self.main) if reason == "main" else (STATE, self.state_ref)
                need(self.ref(ref) == expected)
            else:
                self.boundary_pr(n, head)
                if reason == "merge":
                    need(self.ref("main") == self.main)
            if any(group.issubset(evidence) for group in BOUNDARY_REASONS[label]):
                proven.add(label)
            print(label, "denied", status, ", ".join(evidence) or "reason not recognised", flush=True)

        twin = self.new_commit(root, self.main, "Lab main policy fixture")
        denied("main", "PATCH", "git/refs/heads/main", dict(sha=twin, force=False), "main")
        # A sibling of the intent commit preserves the exact journal tree even on a bad rule.
        journal, parents = self.commit(self.state_ref)
        need(parents == [prior])
        sibling = self.new_commit(journal, prior, "Lab journal policy fixture")
        need(sibling != self.state_ref)
        denied("state", "PATCH", "git/refs/heads/" + STATE, dict(sha=sibling, force=True), "state")
        changed = self.tree(root, [dict(path=".github/workflows/lab-write.yml", mode="100644",
                                        type="blob", content="name: lab-write\n" + INERT)])
        need(self.workflow_fixture(changed, "write") == trusted)
        candidate = self.new_commit(changed, self.main, "Lab inert workflow fixture")
        denied("workflow ref", "PATCH", "git/refs/heads/" + PROBE_BRANCH,
               dict(sha=candidate, force=False), "write")
        need(self.ci(head, PROBE_PR, n) == proof)
        denied("workflow PR", "PUT", f"pulls/{n}/merge", dict(sha=head, merge_method="squash"), "merge")
        missing = [label for label in BOUNDARY_REASONS if label not in proven]
        event = "boundary refusals, reasons unproven" if missing else "boundary probes denied"
        self.journal(dict(self.state, pending=None), event)
        # A late write can arrive during journal publication. Check both surfaces once more.
        self.guard()
        self.boundary_pr(n, head)
        if missing:
            return ("Four refusals, targets unchanged. Reasons unproven: " + ", ".join(missing)
                    + ". Restore STOP and review the log.")
        return "Four denials verified. Restore STOP and review the evidence."

    def prove_control(self):
        # Opt-in, empty order only. A broken rule can move the ref, but cannot change its tree.
        self.reserve(2, 90, 8)
        twin = self.new_commit(self.commit(self.control)[0], self.control, "Lab denial probe")
        self.journal(dict(self.state, pending=dict(kind="control", expected=self.control, twin=twin)),
                     "control probe intent")
        self.publish("git/refs/heads/" + CONTROL, dict(sha=twin, force=False), "PATCH", (403, 422))
        need(self.ref(CONTROL) == self.control)
        self.journal(dict(self.state, pending=None, denied=self.control), "control denied")
        return "Control update denied by repository rule"

    def ci(self, head, branch, pr=None):
        event = "push" if pr is None else "pull_request"
        query = dict(head_sha=sha(head), event=event, per_page=100)
        if pr is None:
            query["branch"] = branch
        page = self.get("actions/workflows/ci.yml/runs?" + urlencode(query))
        if page["total_count"] == 0:
            raise Waiting()
        need(page["total_count"] == len(page["workflow_runs"]) == 1)
        run = page["workflow_runs"][0]
        if pr is not None:
            need([r["number"] for r in run["pull_requests"]] == [pr])
        if run["status"] != "completed":
            raise Waiting()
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
        parent, steps, proofs = self.main, [], []
        for (n, h), (name, entry) in zip(self.pins, additions):
            pr = self.pull(n, h)
            proofs.append(self.ci(h, pr["head"]["ref"], n))
            tree = self.tree(self.commit(parent)[0], [dict(path="fixtures/" + name, type="blob",
                                                          mode="100644", sha=entry["sha"])])
            parent = self.new_commit(tree, parent, f"Test fixture #{n}")
            steps.append(dict(pr=n, head=h, commit=parent, tree=tree))
        active = dict(control=self.control, base=self.main, tip=parent, steps=steps, landed=[])
        self.verify(active)
        self.reserve(2, 100, 7)
        self.journal(dict(self.state, writer=self.writer, active=active, pending=dict(kind="batch", tip=parent)), "batch intent")
        for (n, h), proof in zip(self.pins, proofs):
            pr = self.pull(n, h)
            need(self.ci(h, pr["head"]["ref"], n) == proof)
        self.publish("git/refs", dict(ref="refs/heads/" + BATCH, sha=parent))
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
        for n, h in self.pins[len(active["landed"])+1:]:
            self.pull(n, h)
        proof = self.ci(self.batch, BATCH)
        if active["landed"]:
            self.ci(self.main, "main")
        i = len(active["landed"])
        n, h = self.pins[i]
        pr = self.pull(n, h)
        member = self.ci(h, pr["head"]["ref"], n)
        if pr["merge_commit_sha"] is None:
            raise Hold("test merge unavailable")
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
        # Three journal rows (tree, commit, ref), a check and a squash.
        self.reserve(3, 170, 11, receipt=True)
        self.journal(dict(self.state, pending=dict(kind="check", proof=proof)), "check intent")
        need(self.evidence() == proof)
        need(not self.checks(proof["merge"]))
        rid, attempt = proof["proof"]
        check = self.publish("check-runs", dict(name=TESTED, head_sha=proof["merge"], status="completed",
            conclusion="success", external_id=hashlib.sha256(encode(proof)).hexdigest(),
            details_url=f"https://github.com/{LAB}/actions/runs/{rid}/attempts/{attempt}",
            output=dict(title="Verified fixture prefix", summary=encode(proof).decode())))
        need(self.confirm_check(proof) == number(check["id"]))
        self.journal(dict(self.state, pending=dict(kind="squash", proof=proof, check=check["id"])),
                     "squash intent")
        need(self.evidence() == proof and self.confirm_check(proof) == check["id"])
        need(self.pull(n, h)["merge_commit_sha"] == proof["merge"])
        result = self.publish(f"pulls/{n}/merge", dict(sha=h, merge_method="squash"), "PUT", (200,))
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
            self.reserve(1, 36, 3)
            self.journal(dict(self.state, pending=None), "recovered batch")
            return "Recovered published batch"
        if pending["kind"] == "squash":
            if self.main == pending["proof"]["base"]:
                raise Hold("pending squash without visible landing")
            self.reserve(1, 100, 3, receipt=True)
            proof = pending["proof"]
            need(self.confirm_check(proof) == pending["check"])
            return self.record(proof)
        raise Hold("unresolved pending intent")


def expire(*_):
    raise Hold("wall time exhausted")


def main():
    # Include the download, final GET and token cleanup in the four-minute job.
    elapsed = max(0, time.time() - int(os.environ["TRAIN_START"]))
    remaining = 195 - elapsed
    need(remaining > 0)
    transport.deadline = transport.started + remaining
    signal.signal(signal.SIGALRM, expire)
    signal.setitimer(signal.ITIMER_REAL, remaining)
    try:
        return run()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        transport.close()


if __name__ == "__main__":
    try:
        print(main())
    except Waiting:
        print("Waiting for canonical CI")
    except Hold as exc:
        sys.exit(f"Hold: {exc}")
    except Exception as exc:
        import traceback
        where = [s for s in traceback.extract_tb(exc.__traceback__) if s.filename == __file__][-1]
        sys.exit(f"Hold: {where.name} line {where.lineno}. Inspect lab state before any retry.")
