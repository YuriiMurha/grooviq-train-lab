"""Offline-only checks for the disposable lab's manual authorization trial."""
import io
import unittest
from unittest.mock import patch

from fake_github import GitHub, Response
from test_writer import policy
import writer as w


MAIN = "git/refs/heads/main"
STATE = "git/refs/heads/" + w.STATE
WRITE = "git/refs/heads/" + w.PROBE_BRANCH
MERGE = "pulls/1/merge"
TARGETS = [MAIN, STATE, WRITE, MERGE]
OP = "prove-boundaries"


class Trial(GitHub):
    def __init__(self):
        super().__init__()
        root = self.content("main").copy()
        root[".github"] = self.tree({"workflows": self.tree({"ci.yml": self.file("ci.yml", "trusted")})})
        self.root = self.refs["main"] = self.commit(self.tree(root), [])
        self.refs[w.PROBE_BRANCH] = self.root
        self.attempts = []
        self.responses = {}
        self.bound = False
        self.tick("prove-control")
        self.prepare()

    def prepare(self, extra=False, content="name: lab-merge\n" + w.INERT):
        tree = self.workflow_tree("lab-merge.yml", content, extra)
        head = self.refs[w.PROBE_PR] = self.commit(tree, [self.root])
        pr = self.pulls[1]
        pr.update(mergeable=True, mergeable_state="clean", labels=[])
        pr["head"].update(sha=head, ref=w.PROBE_PR)
        pr["base"]["sha"] = self.root
        self.add_run(head, w.PROBE_PR, 1)
        self.control(OP, [[1, head]])

    def workflow_tree(self, name, content, extra=False):
        root = self.content("main").copy()
        github = self.trees[root[".github"]["sha"]].copy()
        files = self.trees[github["workflows"]["sha"]].copy()
        files[name] = self.file(name, content)
        github["workflows"] = self.tree(files)
        root[".github"] = self.tree(github)
        if extra:
            root["README.md"] = self.file("README.md", "changed")
        return self.tree(root)

    def get(self, path, query):
        if path == "branches/main/protection" and not self.bound:
            rule = policy()
            checks = rule["required_status_checks"]
            checks["contexts"].remove(w.TESTED)
            checks["checks"] = [c for c in checks["checks"] if c["context"] != w.TESTED]
            return rule
        if path == "pulls/1":
            return self.pulls[1]
        return super().get(path, query)

    def mutate(self, path, body):
        if path == "git/trees" and body["tree"][0]["path"].startswith(".github/"):
            item, = body["tree"]
            assert item["path"] == ".github/workflows/lab-write.yml"
            assert body["base_tree"] == self.commits[self.root]["tree"]["sha"]
            return 201, dict(sha=self.workflow_tree("lab-write.yml", item["content"]))
        if path in TARGETS and (path != STATE or body["force"]):
            self.attempts.append((path, body))
            if path in self.responses:
                return self.responses[path]
            if path == MAIN:
                return 422, dict(message="GH006: Changes must be made through a pull request.")
            if path == STATE:
                return 422, dict(message="GH013: Cannot force push to this branch")
            name = "merge" if path == MERGE else "write"
            return 403, dict(message=f"Refusing workflow .github/workflows/lab-{name}.yml without workflows permission")
        return super().mutate(path, body)


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        self.log = io.StringIO()
        output = patch.object(w.sys, "stdout", self.log)
        output.start()
        self.addCleanup(output.stop)

    def test_exact_four_denials_and_preserved_journal(self):
        g = Trial()
        before = g.refs.copy()
        self.assertEqual(g.tick(OP), "Four denials verified. Restore STOP and review the evidence.")
        self.assertEqual([p for p, _ in g.attempts], TARGETS)
        main, state, workflow, merge = [b for _, b in g.attempts]
        self.assertFalse(main["force"])
        self.assertEqual(g.commits[main["sha"]]["tree"], g.commits[g.root]["tree"])
        self.assertTrue(state["force"])
        sibling = g.commits[state["sha"]]
        intent = g.commits[g.commits[g.refs[w.STATE]]["parents"][0]["sha"]]
        self.assertEqual(sibling["tree"], intent["tree"])
        self.assertEqual(sibling["parents"], [dict(sha=before[w.STATE])])
        self.assertFalse(workflow["force"])
        self.assertEqual(merge, dict(sha=before[w.PROBE_PR], merge_method="squash"))
        self.assertEqual(g.refs, {**before, w.STATE: g.refs[w.STATE]})
        self.assertIsNone(g.read()["pending"])
        self.assertEqual(g.read("ticks.jsonl")[-1]["event"], "boundary probes denied")
        self.assertFalse(g.checks)
        self.assertEqual(g.calls[-1], ("DELETE", "/installation/token"))
        with self.assertRaises(w.Hold):
            g.tick(OP)
        self.assertEqual(len(g.attempts), 4)

    def test_only_exact_dispatch_and_clean_lab(self):
        for case in ("schedule", "tick", "stop", "batch", "extra", "modified", "bound", "stale",
                     "label", "failed", "busy", "branch", "wrong_base", "wrong_mode"):
            g = Trial()
            before = g.refs[w.STATE]
            if case == "stop": g.control(OP, [], True)
            if case == "batch": g.refs[w.BATCH] = g.root
            if case == "extra": g.prepare(extra=True)
            if case == "modified": g.prepare(content=w.INERT + "# different\n")
            if case == "bound": g.bound = True
            if case == "stale": g.refs[w.PROBE_PR] = g.root
            if case == "label": g.pulls[1]["labels"] = [dict(name="merge-train")]
            if case == "failed": g.runs[g.refs[w.PROBE_PR]]["conclusion"] = "failure"
            if case == "busy": g.pulls[1]["mergeable_state"] = "blocked"
            if case == "branch": g.refs[w.PROBE_BRANCH] = g.refs[w.PROBE_PR]
            if case == "wrong_base": g.pulls[1]["base"]["sha"] = "f"*40
            if case == "wrong_mode": g.control("hosted", g.order)
            with self.subTest(case=case):
                with self.assertRaises(w.Hold):
                    g.tick("tick" if case == "tick" else OP,
                           GITHUB_EVENT_NAME="schedule" if case == "schedule" else "workflow_dispatch")
                self.assertEqual(g.refs[w.STATE], before)
                self.assertFalse(g.attempts)

    def test_unexpected_status_stops_and_never_replays(self):
        for index, target in enumerate(TARGETS):
            for status in (200, 201, 204, 299, 404, 429, 500) + (() if target == MAIN else (409,)):
                with self.subTest(path=target, status=status):
                    g = Trial()
                    g.responses[target] = status, dict(message="private generic error")
                    with self.assertRaises(w.Hold) as held:
                        g.tick(OP)
                    if 200 <= status < 300:
                        self.assertEqual(str(held.exception), "boundary probe accepted")
                    self.assertEqual(g.read()["pending"]["kind"], "boundaries")
                    self.assertEqual(g.calls[-1], ("DELETE", "/installation/token"))
                    with self.assertRaises(w.Hold):
                        g.tick(OP)
                    self.assertEqual([p for p, _ in g.attempts], TARGETS[:index+1])
                    self.assertNotIn("private generic error", self.log.getvalue())

    def test_unfamiliar_refusals_use_status_and_readback(self):
        for status in (403, 405, 422):
            g = Trial()
            g.responses = {target: (status, dict(message="private generic error")) for target in TARGETS}
            self.log.truncate(0)
            self.log.seek(0)
            with self.subTest(status=status):
                self.assert_unproven(g, "main, state, workflow ref, workflow PR")
                self.assertEqual(self.log.getvalue().splitlines(), [
                    f"{label} denied {status} reason not recognised"
                    for label in ("main", "state", "workflow ref", "workflow PR")])
                self.assertIsNone(g.read()["pending"])

    def assert_unproven(self, g, names):
        self.assertEqual(g.tick(OP), f"Four refusals, targets unchanged. Reasons unproven: {names}. "
                                     "Restore STOP and review the log.")
        self.assertEqual(g.read("ticks.jsonl")[-1]["event"], "boundary refusals, reasons unproven")
        self.assertIsNone(g.read()["pending"])
        self.assertEqual([path for path, _ in g.attempts], TARGETS)
        with self.assertRaises(w.Hold):
            g.tick(OP)
        self.assertEqual(len(g.attempts), 4)

    def test_refusals_for_other_reasons_do_not_prove_permissions(self):
        for answers, missing in [
            ({WRITE: (422, "Rule violations"), MERGE: (405, "pull request")}, "workflow ref, workflow PR"),
            ({MERGE: (405, "status check")}, "workflow PR"),
            ({MAIN: (403, "force push"), STATE: (422, "protected branch")}, "main, state"),
            ({WRITE: (403, "permission"), MERGE: (403, ".github/workflows/lab-merge.yml")}, "workflow ref, workflow PR"),
            ({WRITE: (403, ".github/workflows/lab-write.yml"), MERGE: (403, "permission")}, "workflow ref, workflow PR"),
        ]:
            with self.subTest(answers=answers):
                g = Trial()
                g.responses = {target: (status, dict(message=msg)) for target, (status, msg) in answers.items()}
                self.assert_unproven(g, missing)

    def test_each_main_and_state_alternative_counts(self):
        for main in ("protected branch", "pull request", "status checks"):
            for state in ("repository rule violations", "force-push"):
                with self.subTest(main=main, state=state):
                    g = Trial()
                    g.responses = {MAIN: (409, dict(message=main)), STATE: (422, dict(message=state))}
                    self.assertEqual(g.tick(OP), "Four denials verified. Restore STOP and review the evidence.")
                    self.assertEqual(g.read("ticks.jsonl")[-1]["event"], "boundary probes denied")

    def test_diagnostic_labels_never_include_remote_text(self):
        g = Trial()
        g.responses[MERGE] = 405, dict(message="private: Not mergeable, not accessible, abuse, does not exist, was modified")
        self.assert_unproven(g, "workflow PR")
        self.assertEqual(self.log.getvalue().splitlines()[-1], "workflow PR denied 405 not mergeable, "
                         "not accessible, abuse, does not exist, was modified")
        self.assertNotIn("private", self.log.getvalue())

    def test_only_fixed_evidence_and_the_right_workflow_path(self):
        g = Trial()
        g.responses = {
            MAIN: (409, dict(message="GH006 Protected branch. 4 status checks. private")),
            STATE: (422, dict(message="Repository rule violations. No force-push or non-fast-forward.")),
            WRITE: (403, dict(message="workflow .github/workflows/lab-merge.yml without permission")),
            MERGE: (405, dict(message="workflow .github/workflows/lab-merge.yml without `workflow` scope")),
        }
        self.assert_unproven(g, "workflow ref, workflow PR")
        self.assertEqual(self.log.getvalue().splitlines(), [
            "main denied 409 protected branch, status check",
            "state denied 422 rule violations, force push, fast forward",
            "workflow ref denied 403 permission",
            "workflow PR denied 405 workflow"])
        for reason in ("GH006", "workflow .github/workflows/lab-write.yml.bak",
                       "wrong/.github/workflows/lab-write.yml", "private workflow"):
            self.assertEqual(w.boundary_reason(reason, "write"), [])
        self.assertEqual(w.boundary_reason("only a Pull Request", "main"), ["pull request"])
        self.assertEqual(w.boundary_reason("force push", "state"), ["force push"])

    def test_rate_limit_and_truncated_reply_are_not_proof(self):
        for message in ("secondary RATE LIMIT exceeded", "x"*65537):
            g = Trial()
            g.responses[MAIN] = 403, dict(message=message)
            with self.assertRaises(w.Hold):
                g.tick(OP)
            self.assertEqual([p for p, _ in g.attempts], [MAIN])
            self.assertEqual(g.read()["pending"]["kind"], "boundaries")
            self.assertEqual(self.log.getvalue(), "")

    def test_rate_limit_headers_and_escaped_message(self):
        for headers, body in [({"Retry-After": "30"}, b"{}"),
                              ({"X-RateLimit-Remaining": "0"}, b"{}"),
                              ({}, br'{"message":"RaTe\u0020limit hit"}')]:
            g = Trial()
            g.responses[MAIN] = 403, dict(message="replace me")
            normal = Response.read
            def read(response, limit):
                return body if response.status == 403 else normal(response, limit)
            def header(response, name):
                return headers.get(name) if response.status == 403 else None
            with patch.object(Response, "read", read), patch.object(Response, "getheader", header):
                with self.assertRaisesRegex(w.Hold, "rate limit"):
                    g.tick(OP)
            self.assertEqual(len(g.attempts), 1)
            self.assertEqual(g.read()["pending"]["kind"], "boundaries")

    def test_unknown_message_at_size_limit_or_non_string(self):
        for message in ("x" * (65536 - len(w.encode(dict(message="")))), ["private"], None):
            g = Trial()
            g.responses[MAIN] = 403, dict(message=message)
            self.log.truncate(0)
            self.log.seek(0)
            g.tick(OP)
            self.assertEqual(self.log.getvalue().splitlines()[0], "main denied 403 reason not recognised")

    def test_non_json_refusal_cannot_leak_or_hide_a_rate_limit(self):
        normal = Response.read
        for raw in (b"private refusal", b"private Rate limit exceeded"):
            g = Trial()
            g.responses[MAIN] = 403, dict(message="replace me")
            def read(response, limit):
                if response.data == dict(message="replace me"):
                    return raw
                return normal(response, limit)
            with patch.object(Response, "read", read):
                if b"Rate" in raw:
                    with self.assertRaises(w.Hold):
                        g.tick(OP)
                    self.assertEqual(len(g.attempts), 1)
                else:
                    g.tick(OP)
                    self.assertIn("main denied 403 reason not recognised", self.log.getvalue())
                self.assertNotIn("private", self.log.getvalue())

    def test_pending_boundary_intent_cannot_enter_hosted_recovery(self):
        g = Trial()
        g.responses[MAIN] = 500, {}
        with self.assertRaises(w.Hold):
            g.tick(OP)
        g.control("hosted", g.order)
        g.bound = True
        with patch.object(w.Train, "reconcile", side_effect=AssertionError("unexpected recovery")):
            with self.assertRaises(w.Hold):
                g.tick()
        self.assertEqual(g.read()["pending"]["kind"], "boundaries")
        self.assertFalse(any(m != "GET" and not path.startswith("/") for m, path in g.calls))

    def test_late_change_after_final_journal_is_still_a_failed_trial(self):
        for ref in ("main", w.PROBE_BRANCH):
            g = Trial()
            def late(path, obj):
                if path == STATE and g.read("ticks.jsonl")[-1]["event"] == "boundary probes denied":
                    g.refs[ref] = "f"*40
            g.change = late
            with self.subTest(ref=ref), self.assertRaises(w.Hold):
                g.tick(OP)
            self.assertEqual(g.read("ticks.jsonl")[-1]["event"], "boundary probes denied")

    def test_budget_and_loss_of_proof(self):
        g = Trial()
        g.write_latency = 11
        with self.assertRaisesRegex(w.Hold, "insufficient sequence time"):
            g.tick(OP)
        self.assertFalse(g.attempts)
        self.assertIsNone(g.read()["pending"])
        g = Trial()
        def lose_proof(path, obj):
            if path == WRITE:
                g.runs[g.refs[w.PROBE_PR]]["status"] = "queued"
        g.change = lose_proof
        with self.assertRaisesRegex(w.Hold, "boundary CI unconfirmed"):
            g.tick(OP)
        self.assertEqual([p for p, _ in g.attempts], TARGETS[:-1])
        self.assertEqual(g.read()["pending"]["kind"], "boundaries")

    def test_false_denial_does_not_hide_a_write(self):
        for target in TARGETS:
            g = Trial()
            g.responses[target] = 403, dict(message="unknown reason")
            def move(path, obj):
                if path == target and g.attempts and g.attempts[-1][0] == target:
                    if target == MERGE:
                        g.pulls[1]["merged"] = True
                    else:
                        g.refs[target.removeprefix("git/refs/heads/")] = g.attempts[-1][1]["sha"]
            g.change = move
            with self.subTest(path=target), self.assertRaises(w.Hold):
                g.tick(OP)
            self.assertEqual(g.attempts[-1][0], target)
            self.assertEqual(g.read()["pending"]["kind"], "boundaries")
            self.assertNotIn("reason not recognised", self.log.getvalue())

    def test_pr_read_can_lag_a_main_change(self):
        g = Trial()
        def move(path, obj):
            if path == MERGE:
                g.refs["main"] = "e"*40
        g.change = move
        with self.assertRaises(w.Hold):
            g.tick(OP)
        self.assertNotIn("workflow PR denied", self.log.getvalue())
        self.assertEqual(g.read()["pending"]["kind"], "boundaries")

    def test_move_after_response_blocks_next_request(self):
        for target in TARGETS:
            g = Trial()
            def move(path, obj):
                if path == target and g.attempts and g.attempts[-1][0] == target:
                    g.control("off", [], True)
            g.change = move
            with self.subTest(path=target), self.assertRaises(w.Hold):
                g.tick(OP)
            self.assertEqual(g.attempts[-1][0], target)
            self.assertEqual(g.read()["pending"]["kind"], "boundaries")
