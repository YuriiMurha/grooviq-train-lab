"""Offline-only checks for the disposable lab's manual authorization trial."""
import io
import unittest
from unittest.mock import patch

from fake_github import GitHub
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
        self.assertIn("Four denials", g.tick(OP))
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

    def test_unknown_or_accepted_write_stops_and_never_replays(self):
        for index, target in enumerate(TARGETS):
            for status in (200, 201, 403, 405, 422, 500):
                with self.subTest(path=target, status=status):
                    g = Trial()
                    g.responses[target] = status, dict(message="private generic error")
                    with self.assertRaises(w.Hold):
                        g.tick(OP)
                    self.assertEqual(g.read()["pending"]["kind"], "boundaries")
                    self.assertEqual(g.calls[-1], ("DELETE", "/installation/token"))
                    with self.assertRaises(w.Hold):
                        g.tick(OP)
                    self.assertEqual([p for p, _ in g.attempts], TARGETS[:index+1])
                    self.assertNotIn("private generic error", self.log.getvalue())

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
