"""Offline GitHub responses. Never use a key, network or live repository."""
import copy
import hashlib
import os
import unittest
from unittest.mock import patch

import writer as w


def digest(obj):
    return hashlib.sha1(w.encode(obj)).hexdigest()


def run_data(head, branch, event):
    run = dict(id=17, run_attempt=1, workflow_id=471611638, head_sha=head, event=event,
               head_branch=branch, path=".github/workflows/ci.yml", repository=dict(id=w.LAB_ID),
               head_repository=dict(id=w.LAB_ID), status="completed", conclusion="success")
    jobs = [dict(name=name, run_id=17, run_attempt=1, head_sha=head, runner_id=51,
                 status="completed", conclusion="success",
                 steps=[dict(name="Validate data without executing candidate code", conclusion="success")])
            for name in w.REQUIRED]
    return run, dict(total_count=4, jobs=jobs)


def policy():
    pairs = [(n, 15368) for n in w.REQUIRED] + [(w.TESTED, 7)]
    return dict(enforce_admins=dict(enabled=True), allow_force_pushes=dict(enabled=False),
                allow_deletions=dict(enabled=False), required_status_checks=dict(strict=False,
                checks=[dict(context=n, app_id=i) for n, i in pairs], contexts=[n for n, i in pairs]))


class Trust(unittest.TestCase):
    def test_extra_repository_never_reaches_writer(self):
        for count in (0, 2, 101):
            with patch.object(w, "request", return_value=dict(total_count=count, repositories=[])) as api:
                with self.assertRaises(w.Hold):
                    w.scope("fake")
                api.assert_called_once_with("fake", "GET", "/installation/repositories?per_page=100")

    def test_first_call_and_revocation_on_wrong_scope(self):
        env = dict(GITHUB_REPOSITORY=w.LAB, GITHUB_REPOSITORY_ID=str(w.LAB_ID),
                   GITHUB_REF="refs/heads/main", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="a"*40,
                   GITHUB_EVENT_NAME="schedule", OPERATION="tick", IDENTITY_MATCH="true", TRAIN_APP_PRIVATE_KEY="fake",
                   TRAIN_IDENTITY=w.encode(dict(TRAIN_APP_ID="7", TRAIN_INSTALLATION_ID="8",
                                                TRAIN_CLIENT_ID="fakeclientid")).decode())
        with patch.dict(os.environ, env, clear=True), patch.object(w, "jwt", return_value="auth"), \
                patch.object(w, "identity", return_value="lab"), patch.object(w, "request") as api:
            repo = dict(id=w.LAB_ID, full_name="somewhere/else", owner=dict(id=w.OWNER))
            api.side_effect = [dict(token="fake", permissions=w.PERMISSIONS),
                               dict(total_count=1, repositories=[repo]), None]
            with self.assertRaises(w.Hold):
                w.run()
            self.assertEqual([x.args[1:3] for x in api.call_args_list], [
                ("POST", "/app/installations/8/access_tokens"),
                ("GET", "/installation/repositories?per_page=100"),
                ("DELETE", "/installation/token")])
            self.assertEqual(api.call_args_list[0].args[3], {})

    def test_excess_permissions_rejected(self):
        app = dict(id=7, owner=dict(id=w.OWNER), permissions=w.PERMISSIONS, slug="lab")
        row = dict(id=8, app_id=7, account=dict(id=w.OWNER), target_type="User",
                   suspended_at=None, repository_selection="selected", permissions=w.PERMISSIONS)
        for changes in (dict(permissions={**w.PERMISSIONS, "workflows":"write"}),
                        dict(repository_selection="all"), dict(id=9), dict(suspended_at="today")):
            with patch.object(w, "request", side_effect=[app, [{**row, **changes}]]):
                with self.assertRaises(w.Hold):
                    w.identity("fake", 7, 8)

    def test_protection_and_proof(self):
        w.protection(policy(), 7)
        with self.assertRaises(w.Hold):
            w.protection(policy(), 8)
        args = ("a"*40, w.BATCH, "push")
        run, jobs = run_data(*args)
        self.assertEqual(w.qualify(run, jobs, *args), [17, 1])
        for bad in (dict(conclusion="skipped"), dict(runner_id=0), dict(run_attempt=2),
                    dict(head_sha="b"*40), dict(steps=[]), dict(run_id=19)):
            altered = copy.deepcopy(jobs)
            altered["jobs"][0].update(bad)
            with self.assertRaises(w.Hold):
                w.qualify(run, altered, *args)

    def test_no_write_when_ref_moves(self):
        t = w.Train("fake", 7, "a"*40)
        t.control, t.batch, t.state_ref, t.mode = "c"*40, "b"*40, "d"*40, "hosted"
        for changed in ("main", w.BATCH, w.STATE, w.CONTROL):
            refs = {"main":t.main,w.BATCH:t.batch,w.STATE:t.state_ref,w.CONTROL:t.control}
            refs[changed] = "e"*40
            with patch.object(t, "ref", side_effect=refs.get), patch.object(t, "control_rule"), \
                    patch.object(w, "scope"), patch.object(t, "get", return_value=policy()), \
                    patch.object(w, "request") as api, self.assertRaises(w.Hold):
                t.write("check-runs", {})
            api.assert_not_called()


class Sandbox(w.Train):
    def __init__(self):
        super().__init__("fake", 7, "a"*40)
        self.writer = 23
        self.control, self.state_ref, self.batch, self.mode = "c"*40, "d"*40, None, "hosted"
        self.pins = [(1, "1"*40), (2, "2"*40)]
        self.state = dict(version=1, stopped=None, pending=None, denied="0"*40)
        self.ledger, self.ticks, self.writes, self.merged = [], [], [], {}
        self.check_rows, self.trees, self.commits = {}, {}, {}
        self.journaled = None
        self.commits[self.main] = (self.add_tree({}), [])
        for n, h in self.pins:
            entry = dict(path=f"x{n}.json", mode="100644", type="blob", sha=h)
            self.commits[h] = (self.add_tree({entry["path"]:entry}), [self.main])
        self.fail_at = None
        self.withdrawn = False

    def add_tree(self, rows):
        tree = digest(rows)
        self.trees[tree] = rows.copy()
        return tree

    def layout(self, root):
        return {}, self.trees[root].copy()

    def tree(self, base, changes):
        result = self.trees[base].copy()
        row, = changes
        name = row["path"].split("/")[1]
        result[name] = dict(row, path=name)
        return self.add_tree(result)

    def blob(self, entry, limit):
        return b'{"a":1,"b":2,"sum":3}'

    def commit(self, revision):
        return self.commits[revision]

    def new_commit(self, tree, parent, message):
        key = digest([tree, parent, message])
        self.commits[key] = (tree, [parent])
        return key

    def guard(self):
        pass

    def ref(self, name):
        return self.batch

    def get(self, path):
        return self.merged[int(path.split("/")[1])]

    def pull(self, n, h):
        w.need(not self.withdrawn)
        merge = digest([self.main, h])
        if self.batch:
            self.commits.setdefault(merge, (self.state["active"]["steps"][n-1]["tree"], [self.main, h]))
        return dict(merge_commit_sha=merge, head=dict(ref="fixture/x"))

    def ci(self, head, branch, pr=None):
        return [17, 1]

    def checks(self, revision):
        return self.check_rows.get(revision, [])

    def journal(self, state, event, receipt=None):
        self.state = copy.deepcopy(state)
        self.journaled = copy.deepcopy(state)
        if receipt:
            self.ledger.append(copy.deepcopy(receipt))

    def write(self, path, body, method="POST", status=201):
        self.writes.append((path, body))
        if path == "git/refs":
            self.batch = body["sha"]
            return {}
        if path == "check-runs":
            self.check_rows[body["head_sha"]] = [dict(body, app=dict(id=7), id=91)]
            if self.fail_at == "check":
                raise TimeoutError()
            return dict(id=91)
        n = int(path.split("/")[1])
        tree = self.state["active"]["steps"][n-1]["tree"]
        squash = self.new_commit(tree, self.main, "squash")
        self.merged[n] = dict(merged=True, merged_by=dict(type="Bot",id=23),
                              head=dict(sha=body["sha"]), base=dict(ref="main"), merge_commit_sha=squash)
        if self.fail_at == "squash":
            self.main = squash
            raise TimeoutError()
        return dict(merged=True, sha=squash)


class Landing(unittest.TestCase):
    def setUp(self):
        self.t = Sandbox()
        self.t.build()

    def test_prefix_and_complete(self):
        t = self.t
        t.land()
        self.assertEqual(t.ledger[0]["status"], "partial")
        self.assertEqual(len(t.check_rows), 1)
        t.land()
        self.assertEqual(t.ledger[-1]["status"], "complete")
        self.assertEqual(t.commit(t.main)[0], t.commit(t.batch)[0])
        self.assertFalse(set(t.check_rows) & {head for n, head in t.pins})

    def test_stale_merge_or_wrong_tree(self):
        t = self.t
        h = t.pins[0][1]
        merge = t.pull(1,h)["merge_commit_sha"]
        tree, parents = t.commit(merge)
        for bad in [(tree, parents[::-1]), ("f"*40, parents)]:
            t.commits[merge] = bad
            with self.assertRaises(w.Hold):
                t.land()
        self.assertEqual(len(t.writes), 1)

    def test_check_timeout_and_withdrawal(self):
        t = self.t
        t.fail_at = "check"
        with self.assertRaises(TimeoutError):
            t.land()
        self.assertEqual(t.journaled["pending"]["kind"], "check")
        with self.assertRaises(w.Hold):
            t.reconcile()
        self.assertEqual(len(t.writes), 2)
        t = Sandbox()
        t.build()
        t.withdrawn = True
        with self.assertRaises(w.Hold):
            t.land()
        self.assertEqual(len(t.writes), 1)

    def test_lost_squash_reply_never_replays(self):
        t = self.t
        t.fail_at = "squash"
        with self.assertRaises(TimeoutError):
            t.land()
        t.state = t.journaled
        self.assertEqual(t.state["pending"]["kind"], "squash")
        t.reconcile()
        self.assertEqual(len(t.writes), 3)
        self.assertEqual(t.ledger[-1]["status"], "partial")


class EdgeCases(unittest.TestCase):
    def test_api_tree_and_duplicate_paths(self):
        t = w.Train("fake", 7, "a"*40)
        entry = dict(path="STOP", mode="100644")
        obj = dict(sha=t.main, truncated=False, tree=[entry])
        with patch.object(t, "get", return_value=obj):
            self.assertEqual(t.entries(t.main), {"STOP":entry})
            obj["tree"].append(entry)
            with self.assertRaises(w.Hold):
                t.entries(t.main)
            obj.update(truncated=True, tree=[])
            with self.assertRaises(w.Hold):
                t.entries(t.main)

    def test_stop_and_inactive_modes_prevent_writes(self):
        t = w.Train("fake", 7, "a"*40)
        refs = {"main":t.main,w.BATCH:None,w.STATE:"d"*40,w.CONTROL:"c"*40}
        repo = dict(id=w.LAB_ID, full_name=w.LAB, default_branch="main", allow_squash_merge=True,
                    allow_merge_commit=False, allow_rebase_merge=False)
        for mode,stop in [("off",False), ("local",False), ("hosted",True), ("prove-control",True)]:
            control = {"control.json":{}}
            if stop:
                control["STOP"] = {}
            with patch.object(t, "ref", side_effect=refs.get), patch.object(t, "control_rule"), \
                    patch.object(t, "get", return_value=repo), patch.object(t, "entries", return_value=control), \
                    patch.object(t, "commit", return_value=(t.main,[])), patch.object(t, "write") as write, \
                    patch.object(t, "blob", return_value=w.encode(dict(version=1, mode=mode,batch=1,order=[]))):
                self.assertEqual(t.step("tick"), "STOP or inactive mode")
                write.assert_not_called()

    def test_ambiguous_checks_and_bare_head_success_hold(self):
        t = Sandbox()
        t.build()
        t.check_rows[t.pins[0][1]] = [dict(conclusion="success")]
        with self.assertRaises(w.Hold):
            t.land()
        t.check_rows.clear()
        proof = t.evidence()
        t.check_rows[proof["merge"]] = [dict(app=dict(id=9), head_sha=proof["merge"],
            external_id=hashlib.sha256(w.encode(proof)).hexdigest(), status="completed", conclusion="success")]
        with self.assertRaises(w.Hold):
            t.confirm_check(proof)
        self.assertEqual(len(t.writes), 1)

    def test_wrong_squash_or_missing_reply_cannot_complete(self):
        t = Sandbox()
        t.build()
        t.fail_at = "squash"
        with self.assertRaises(TimeoutError):
            t.land()
        t.commits[t.main] = (t.commit(t.batch)[0], [t.state["active"]["base"]])
        with self.assertRaises(w.Hold):
            t.reconcile()
        self.assertFalse(t.ledger)
        self.assertEqual(len(t.writes), 3)

    def test_fixture_schema_and_order(self):
        for value in (b'{"a":1,"b":2,"sum":0}', b'{"a":true,"b":2,"sum":3}',
                      b'{"a":1,"a":1,"b":2,"sum":3}'):
            with self.assertRaises(w.Hold):
                w.fixture(value)
        for order in ([[1,"a"*40],[1,"b"*40]], [[1,"a"*40],[2,"a"*40]], [[True,"a"*40]]):
            with self.assertRaises(w.Hold):
                w.validate_order(dict(version=1,mode="hosted",batch=2,order=order))
