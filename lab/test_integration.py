"""Integration tests use the real transport, guards, journal and recovery."""
import copy
import unittest
from unittest.mock import patch

import writer as w
from fake_github import GitHub


def replace(path, changes, occurrence=1):
    hits = 0

    def change(p, obj):
        nonlocal hits
        if p == path:
            hits += 1
            if hits == occurrence:
                if callable(changes):
                    changes(obj)
                else:
                    obj.update(changes)
    return change


def writes(g):
    return [p for verb,p in g.calls if verb != "GET" and not p.startswith("/")]


class Integration(unittest.TestCase):
    def test_exact_ref_and_four_landings(self):
        g = GitHub(4)
        g.refs.update({"main-2":g.root, w.BATCH+"-prior":g.root, w.STATE+"-old":g.root})
        g.ready()
        self.assertNotEqual(g.read()["denied"],g.refs[w.CONTROL])
        g.tick()
        self.assertEqual(g.read()["active"]["tip"],g.refs[w.BATCH])
        for i in range(1,5):
            g.latency = 0.65
            g.tick()
            self.assertLess(g.elapsed,195)
            self.assertEqual(len(g.checks),i)
            self.assertFalse(set(g.checks) & {head for n,head in g.order})
            self.assertIsNone(g.read()["pending"])
            row = g.read("ledger.jsonl")[-1]
            self.assertEqual(row["status"],"partial" if i < 4 else "complete")
            self.assertEqual(len(row["landed_prefix"]),i)
            self.assertEqual(row["landed_tip"],g.refs["main"])
            self.assertEqual(row["match"],True)
            self.assertEqual(len({id(c) for c,m in g.connections if m == "GET"}),1)
            self.assertEqual(len({id(c) for c,m in g.connections if m != "GET"}),len(writes(g))+2)
            for path,hits in g.reads.items():
                if path.startswith(("git/commits/","git/trees/","git/blobs/")):
                    self.assertEqual(hits,1)
        self.assertEqual(row["landed_tree"],row["tested_tree"])
        g.tick()
        self.assertFalse(writes(g))

    def test_insufficient_time_or_rows_never_exposes_success(self):
        for op,rows,receipts in [("probe",127,0),("build",127,0),("land",126,0),("land",0,32)]:
            with self.subTest(op=op,rows=rows):
                g = GitHub()
                if op != "probe":
                    g.ready()
                if op == "land":
                    g.tick()
                g.reset_state(g.read(),rows,receipts)
                with self.assertRaisesRegex(w.Hold,"journal capacity"):
                    g.tick("prove-control" if op=="probe" else "tick")
                self.assertIsNone(g.read()["pending"])
                self.assertNotIn("git/refs",writes(g))
                self.assertFalse(g.checks)
        g = GitHub(4).published()
        for _ in range(3):
            g.tick()
        before = g.refs.copy()
        for latency in (0.85, 1.1, 1.2):
            g.latency = latency
            with self.assertRaisesRegex(w.Hold,"insufficient sequence time"):
                g.tick()
            self.assertEqual(g.refs,before)
            self.assertFalse(writes(g))
        g.latency = 0.6
        g.reset_state(g.read(),125,31)
        g.tick()
        self.assertEqual(len(g.read("ticks.jsonl")),128)
        self.assertEqual(len(g.read("ledger.jsonl")),32)

    def test_stopped_and_oversized_state(self):
        g = GitHub().published()
        for changes in (dict(stopped="halt"),dict(version=2),dict(writer=24),dict(denied="bad"),
                        dict(padding="x"*58000)):
            with self.subTest(changes=list(changes)):
                t = copy.deepcopy(g)
                t.reset_state(dict(t.read(),**changes))
                with self.assertRaises(w.Hold):
                    t.tick()
                self.assertFalse(writes(t))

    def test_environment_boundaries(self):
        for override in [dict(GITHUB_REF="refs/heads/pr"), dict(GITHUB_REPOSITORY="other"),
                         dict(GITHUB_RUN_ATTEMPT="2"),dict(IDENTITY_MATCH="false"),
                         dict(OPERATION="not-a-tick"),dict(GITHUB_EVENT_NAME="schedule"),
                         dict(TRAIN_IDENTITY='{"TRAIN_APP_ID":"7","TRAIN_INSTALLATION_ID":"8","TRAIN_CLIENT_ID":"bad!"}')]:
            g = GitHub()
            with self.subTest(override=list(override)), self.assertRaises(w.Hold):
                g.tick("prove-control",**override)
            self.assertFalse(g.calls)

    def test_auth_and_scope(self):
        for path, change in [
            ("/app",dict(id=8)), ("/app",dict(slug="bad/name")),
            ("/app/installations",lambda v:v.append(v[0])),
            ("/app/installations",lambda v:v[0].update(app_id=11)),
            ("/app/installations/8/access_tokens",dict(permissions={})),
            ("/users/lab%5Bbot%5D",dict(type="User")),
            ("/installation/repositories",dict(total_count=2)),
            ("/installation/repositories",lambda v:v["repositories"][0].update(id=11)),
            ("",dict(default_branch="other")),
        ]:
            with self.subTest(path=path):
                g = GitHub()
                g.change = replace(path,change)
                with self.assertRaises(w.Hold):
                    g.tick("audit")
                self.assertFalse(writes(g))
                if ("GET","/installation/repositories") in g.calls:
                    self.assertEqual(g.calls[-1],("DELETE","/installation/token"))

    def test_interrupt_revokes_and_no_redirects_or_pagination(self):
        g = GitHub()
        def abort(m,p,b):
            if p=="/installation/repositories":
                raise KeyboardInterrupt
        g.intercept = abort
        with self.assertRaises(KeyboardInterrupt):
            g.tick()
        self.assertEqual(g.calls[-1],("DELETE","/installation/token"))
        g.intercept = lambda m,p,b:(302,{}) if p=="/app" else None
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertEqual(len(g.calls),1)
        g = GitHub()
        g.link = "next"
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertEqual(len(g.calls),1)

    def test_rules_and_pr_protection(self):
        admin = dict(actor_id=7,actor_type="Integration",bypass_mode="always")
        for path,change in [
            ("rulesets/30707937",dict(enforcement="disabled")),
            ("rulesets/30742556",dict(rules=[])),
            ("rulesets/30742556",dict(bypass_actors=[admin])),
            ("rulesets/30707937",dict(conditions={})),
            ("branches/main/protection",dict(enforce_admins=dict(enabled=False))),
            ("branches/main/protection",dict(required_pull_request_reviews=dict(required_approving_review_count=1))),
            *[("branches/main/protection",dict(required_pull_request_reviews=dict(
                required_approving_review_count=0,bypass_pull_request_allowances={k:["unexpected"]})))
              for k in ("users","teams","apps")],
        ]:
            g = GitHub().published()
            g.change = replace(path,change)
            with self.subTest(path=path,change=change), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def test_prove_control_denial(self):
        g = GitHub()
        g.denial = "generic refusal, private details"
        with self.assertRaisesRegex(w.Refused,"^refused 422$"):
            g.tick("prove-control")
        self.assertEqual(g.read()["stopped"]["reason"],"refused 422")
        for status in (200,500):
            g = GitHub()
            g.intercept = lambda m,p,b:(status,{}) if p=="git/refs/heads/"+w.CONTROL else None
            with self.assertRaises(w.Hold):
                g.tick("prove-control")
            self.assertNotIn("denied",g.read())
        g = GitHub()
        g.control("prove-control",g.order)
        with self.assertRaises(w.Hold):
            g.tick("prove-control")
        self.assertFalse(writes(g))

    def test_control_move_before_ref_mutations(self):
        for target in ["control probe intent","batch intent","check intent","squash intent"]:
            g = GitHub()
            if target != "control probe intent":
                g.ready()
            if target in ("check intent","squash intent"):
                g.tick()
            def stop(path, obj):
                if path=="git/refs/heads/"+w.STATE and g.read("ticks.jsonl")[-1]["event"]==target:
                    g.control("off",[],True)
            g.change = stop
            with self.subTest(target=target), self.assertRaises(w.Hold):
                g.tick("prove-control" if target=="control probe intent" else "tick")
            self.assertEqual(writes(g)[-1],"git/refs/heads/"+w.STATE)
            self.assertFalse(g.pulls[1]["merged"])

    def test_refused_vs_ambiguous(self):
        for path,status in [("git/refs",422),("check-runs",403),("pulls/1/merge",405),("pulls/1/merge",409)]:
            g = GitHub().ready()
            if path!="git/refs":
                g.tick()
            g.intercept = lambda m,p,b:(status,dict(message="private")) if p==path else None
            with self.subTest(path=path), self.assertRaisesRegex(w.Refused,f"refused {status}"):
                g.tick()
            self.assertIsNone(g.read()["pending"])
            self.assertEqual(g.read()["stopped"]["reason"],f"refused {status}")
            self.assertEqual(g.read("ticks.jsonl")[-1]["event"],f"refused {status}")
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        for path,kind in [("check-runs","check"),("pulls/1/merge","squash")]:
            g = GitHub().published()
            g.intercept = lambda m,p,b:(503,{}) if p==path else None
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertEqual(g.read()["pending"]["kind"],kind)
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def lost(self,path):
        g = GitHub().ready()
        if path!="git/refs":
            g.tick()
        def lose(p,obj):
            if p==path:
                raise TimeoutError
        g.change = lose
        with self.assertRaises(TimeoutError):
            g.tick()
        g.change = lambda p,obj: None
        return g

    def test_uncertain_publication_and_squash(self):
        for path in ("git/refs","pulls/1/merge"):
            g = self.lost(path)
            g.tick()
            self.assertIsNone(g.read()["pending"])
            self.assertNotIn(path,writes(g))
            if path=="pulls/1/merge":
                self.assertEqual(g.read("ledger.jsonl")[-1]["landed_tip"],g.refs["main"])
        g = self.lost("check-runs")
        with self.assertRaisesRegex(w.Hold,"pending"):
            g.tick()
        self.assertFalse(writes(g))

    def test_recovery_requires_same_writer_proof_and_parent(self):
        initial = self.lost("pulls/1/merge")
        for change in (dict(merged_by=dict(type="User",id=23)), dict(merged_by=dict(type="Bot",id=17)),
                       dict(merged=False),dict(merge_commit_sha="b"*40)):
            g = copy.deepcopy(initial)
            g.change = replace("pulls/1",change)
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        for change in (dict(id=93),dict(external_id="bad"),dict(app=dict(id=9)),
                       dict(conclusion="failure"),dict(head_sha="b"*40)):
            g = copy.deepcopy(initial)
            next(iter(g.checks.values()))[0].update(change)
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        for key in ("parents","tree"):
            g = copy.deepcopy(initial)
            g.commits[g.refs["main"]][key] = [] if key=="parents" else {"sha":"a"*40}
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def test_candidate_and_mutable_evidence(self):
        initial = GitHub().published()
        for change in (dict(labels=[]),dict(draft=True),dict(auto_merge={}),dict(state="closed"),
                       dict(head=dict(sha="b"*40,repo=dict(id=w.LAB_ID),ref="fixture/1")),
                       dict(base=dict(ref="main",repo=dict(id=8)))):
            g = copy.deepcopy(initial)
            g.change = replace("pulls/1",change)
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        for seen in [2,3,4]:
            g = copy.deepcopy(initial)
            g.change = replace("pulls/1",dict(merge_commit_sha="c"*40),seen)
            with self.assertRaises((w.Hold,KeyError)):
                g.tick()
            self.assertFalse(g.pulls[1]["merged"])
            if seen==2:
                self.assertFalse(g.checks)
        g = copy.deepcopy(initial)
        g.checks[g.order[0][1]] = [dict(name=w.TESTED)]
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertFalse(writes(g))

    def test_ci_and_tree_validation(self):
        initial = GitHub().published()
        for path,change in [
            ("actions/runs/2",dict(run_attempt=2)),
            ("actions/workflows/ci.yml/runs",dict(total_count=2)),
            ("actions/runs/2/jobs",dict(total_count=3)),
            ("git/commits/"+initial.root,dict(sha="f"*40)),
            ("git/trees/"+initial.commits[initial.root]["tree"]["sha"],dict(truncated=True)),
            ("pulls/1",dict(merge_commit_sha=None)),
        ]:
            g = copy.deepcopy(initial)
            g.change = replace(path,change)
            with self.subTest(path=path), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        for changes in (dict(status="queued"),dict(conclusion="failure"),dict(event="pull_request"),
                        dict(head_branch="other"),dict(workflow_id=33)):
            g = copy.deepcopy(initial)
            g.runs[g.refs[w.BATCH]].update(changes)
            with self.assertRaises((w.Hold,w.Waiting)):
                g.tick()
            self.assertFalse(writes(g))

    def test_control_and_fixture_shapes(self):
        order = [[1,"1"*40]]
        valid = dict(version=1,mode="hosted",batch=1,order=order)
        for override in [dict(version=2),dict(mode="unknown"),dict(batch=5),
                         dict(order=order+[[2,"2"*40]]),dict(order=[[1,"1"*40,2]])]:
            with self.subTest(override=override), self.assertRaises(w.Hold):
                w.validate_order({**valid,**override})
        with self.assertRaises(w.Hold):
            w.fixture(b'{"a":1,"b":2,"sum":3}' + b' '*256)
        with self.assertRaises(w.Hold):
            w.number(False)
        with self.assertRaises(w.Hold):
            w.sha("a"*39)
        g = GitHub()
        g.change = replace("/app",dict(ignored="x"*2_000_000))
        with self.assertRaises(w.Hold):
            g.tick()
        g = GitHub().published()
        g.jobs[2]["jobs"][0]["name"] = "other"
        with self.assertRaises(w.Hold):
            g.tick()

    def test_complete_ref_listing(self):
        for rows in ({}, "bad", [dict(ref="refs/heads/main",object=dict(type="tag",sha="f"*40))],
                     [dict(ref="refs/heads/main",object=dict(type="commit",sha="f"*40))]*2, []):
            t = w.Train("fake",7,"a"*40)
            with patch.object(t,"get",return_value=rows), self.assertRaises(w.Hold):
                t.ref("main")
        with patch.object(t,"get",return_value={}):
            with self.assertRaises(w.Hold):
                t.ref(w.BATCH)

    def test_changed_rules_and_scope_at_write_time(self):
        for path,change in [("/installation/repositories",dict(total_count=2)),
                            ("rulesets/30742556",dict(enforcement="disabled"))]:
            g = GitHub().published()
            g.change = replace(path,change,2)
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        g = GitHub()
        g.change = replace("rulesets/30707937",dict(enforcement="disabled"))
        with self.assertRaises(w.Hold):
            g.tick("audit")
        with self.assertRaises(w.Hold):
            g.tick("audit",GITHUB_SHA="d"*40)

    def test_invalid_blob(self):
        for bad in ("link","size","encoding","sum","malformed"):
            g = GitHub().ready()
            h = g.order[0][1]
            root = g.trees[g.commits[h]["tree"]["sha"]]
            entry = g.trees[root["fixtures"]["sha"]]["fixture-1.json"]
            if bad=="link":
                entry["mode"] = "120000"
            if bad=="size":
                entry["size"] += 1
            if bad=="encoding":
                g.change = replace("git/blobs/"+entry["sha"],dict(encoding="raw"))
            if bad=="sum":
                g.blobs[entry["sha"]] = g.blobs[entry["sha"]].replace(b"3",b"4")
            if bad=="malformed":
                entry["size"] = 257
            with self.subTest(bad=bad), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def test_untrusted_files_and_ancestry(self):
        for bad in ("root","overwrite","name","folder","parent","max"):
            g = GitHub().ready()
            h = g.order[0][1]
            root = g.trees[g.commits[h]["tree"]["sha"]]
            folder = g.trees[root["fixtures"]["sha"]]
            if bad=="root":
                root[".github"] = g.file(".github","unexpected")
            if bad=="overwrite":
                folder["sample.json"] = g.file("sample.json","changed")
            if bad=="name":
                folder["bad"] = dict(folder.pop("fixture-1.json"),path="bad")
            if bad=="folder":
                root["fixtures"]["mode"] = "100644"
            if bad=="parent":
                g.commits[h]["parents"] = []
            if bad=="max":
                initial = g.trees[g.content("main")["fixtures"]["sha"]]
                for i in range(15):
                    name = f"old{i}.json"
                    initial[name] = folder[name] = g.file(name,"{}")
            with self.subTest(bad=bad), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def test_changed_state_and_control_files(self):
        for ref in (w.CONTROL,w.STATE):
            g = GitHub().ready()
            g.content(ref)["other"] = g.file("other","")
            with self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
        g = GitHub().ready()
        g.reset_state(dict(g.read(),denied=g.refs[w.CONTROL]))
        with self.assertRaises(w.Hold):
            g.tick()
        g = GitHub().published()
        del g.refs[w.BATCH]
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertFalse(writes(g))

    def test_wrong_returned_objects_and_visibility(self):
        g = GitHub().ready()
        g.change = replace("git/commits",dict(sha=g.root))
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertEqual(writes(g),["git/trees","git/commits"])
        for branch,event in [(w.STATE,"control denied"),(w.BATCH,"batch intent"),
                             (w.CONTROL,"control probe intent")]:
            g = GitHub()
            if branch == w.BATCH:
                g.ready()
            def stale(path,obj):
                if (path == "git/matching-refs/heads/"+branch and g.read("ticks.jsonl")
                        and g.read("ticks.jsonl")[-1]["event"] == event and obj
                        and (branch!=w.CONTROL or ("PATCH","git/refs/heads/"+branch) in g.calls)):
                    obj[0]["object"]["sha"] = "e"*40
                    g.change = lambda p,v: None
            g.change = stale
            with self.subTest(branch=branch), self.assertRaises(w.Hold):
                g.tick("tick" if branch==w.BATCH else "prove-control")

    def test_changed_proof_during_publication(self):
        g = GitHub().ready()
        g.runs[g.order[0][1]]["pull_requests"] = []
        with self.assertRaises(w.Hold):
            g.tick()
        g = GitHub().ready()
        def supersede(path,obj):
            if path=="git/refs/heads/"+w.STATE:
                g.runs[g.order[0][1]]["run_attempt"] = 2
                for j in g.jobs[1]["jobs"]:
                    j["run_attempt"] = 2
        g.change = supersede
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertNotIn(w.BATCH,g.refs)
        g = GitHub().ready()
        def wrong_tree(method,path,body):
            if path=="git/trees" and body["tree"][0]["path"].startswith("fixtures/"):
                return 201,dict(sha=g.commits[g.root]["tree"]["sha"])
        g.intercept = wrong_tree
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertFalse(g.read()["pending"])

    def test_changed_test_merge_and_duplicated_checks(self):
        for bad in ("tree","parents","count","existing","late","check-id","merge-result"):
            g = GitHub().published()
            merge = g.merge(1)
            path = "commits/"+merge+"/check-runs"
            if bad=="tree":
                g.change = replace("git/commits/"+merge,dict(tree={"sha":"a"*40}))
            if bad=="parents":
                g.change = replace("git/commits/"+merge,lambda v:v["parents"].reverse())
            if bad=="count":
                g.change = replace(path,dict(total_count=1))
            if bad in ("existing","late"):
                g.change = replace(path,dict(total_count=1, check_runs=[dict(name=w.TESTED)]),
                                   1 if bad=="existing" else 2)
            if bad=="check-id":
                g.change = replace("check-runs",dict(id=16))
            if bad=="merge-result":
                g.change = replace("pulls/1/merge",dict(merged=False))
            with self.subTest(bad=bad), self.assertRaises(w.Hold):
                g.tick()
            if bad in ("tree","parents","count","existing","late"):
                self.assertFalse(g.checks)
            if bad=="existing":
                self.assertFalse(writes(g))
            if bad=="check-id":
                self.assertEqual(g.read()["pending"]["kind"],"check")
            self.assertFalse(g.read("ledger.jsonl"))

    def test_untrusted_batch_or_landed_prefix(self):
        for bad in ("control","pr","parent","layout","prefix","tip","base","finished","old"):
            g = GitHub(2).published()
            if bad in ("prefix","base","finished","old"):
                g.tick()
            if bad in ("finished","old"):
                g.tick()
            state = g.read()
            active = state["active"]
            if bad=="control":
                active["control"] = "d"*40
            if bad=="pr":
                active["steps"][0]["pr"] = 3
            if bad=="parent":
                g.commits[active["tip"]]["parents"] = []
            if bad=="layout":
                g.trees[active["steps"][0]["tree"]]["other"] = g.file("other","")
            if bad=="prefix":
                active["landed"][0][0] = 8
            if bad=="tip" or bad=="old":
                g.refs[w.BATCH] = "d"*40
            if bad=="base":
                g.refs["main"] = g.root
            if bad=="finished":
                active["steps"][1]["pr"] = 7
            g.reset_state(state)
            with self.subTest(bad=bad), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def test_recovery_rechecks_receipt_and_capacity(self):
        initial = self.lost("pulls/1/merge")
        for bad in ("head","ci","parents","space","control","protect"):
            g = copy.deepcopy(initial)
            state = g.read()
            proof = state["pending"]["proof"]
            if bad in ("head","ci"):
                if bad=="head":
                    proof["head"] = "f"*40
                else:
                    proof["proof"] = [34,2]
                next(iter(g.checks.values()))[0]["external_id"] = w.hashlib.sha256(w.encode(proof)).hexdigest()
            if bad=="parents":
                g.commits[proof["merge"]]["parents"].reverse()
            if bad=="control":
                state["active"]["control"] = "f"*40
            if bad=="protect":
                g.change = replace("branches/main/protection",dict(enforce_admins=dict(enabled=False)))
            g.reset_state(state,receipts=32 if bad=="space" else 0)
            with self.subTest(bad=bad), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))
            if bad=="protect":
                self.assertFalse(any("check-runs" in path for verb,path in g.calls))

        for bad in ("capacity","pin"):
            g = self.lost("git/refs")
            state = g.read()
            if bad=="pin":
                state["active"]["steps"][0]["pr"] = 7
            g.reset_state(state,rows=128 if bad=="capacity" else 0)
            with self.subTest(bad=bad), self.assertRaises(w.Hold):
                g.tick()
            self.assertFalse(writes(g))

    def test_journal_defends_own_limits(self):
        for rows, value in [(128,{}), (0,{"oversized":"x"*65536})]:
            train = w.Train("fake",7,"a"*40)
            train.ticks, train.ledger = [{}]*rows, []
            with patch.dict(w.os.environ,GITHUB_RUN_ID="37"), self.assertRaises(w.Hold):
                train.journal(value,"test")

    def test_deadline_includes_download(self):
        with patch.dict(w.os.environ,TRAIN_START="0"), patch.object(w,"run") as writer:
            with self.assertRaises(w.Hold):
                w.main()
            writer.assert_not_called()

    def test_no_result_on_unverified_control_or_publication(self):
        for branch in [w.CONTROL,w.BATCH]:
            g = GitHub()
            if branch == w.BATCH:
                g.ready()
            def stale(path,obj):
                if path == "git/matching-refs/heads/"+branch and obj and (
                        ("PATCH","git/refs/heads/"+w.CONTROL) in g.calls or ("POST","git/refs") in g.calls):
                    obj[0]["object"]["sha"] = "e"*40
                    g.change = lambda p,v: None
            g.change = stale
            with self.assertRaises(w.Hold):
                g.tick("prove-control" if branch==w.CONTROL else "tick")
            self.assertEqual(g.calls[-2],("GET","git/matching-refs/heads/"+branch))

    def test_false_commit_reply_stops_before_verification(self):
        g = GitHub().ready()
        g.change = replace("git/commits",dict(sha=g.root))
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertEqual(g.calls[-2],("POST","git/commits"))

    def test_no_untrusted_prefix_or_excess_landing(self):
        g = GitHub().published()
        state = g.read()
        state["active"]["landed"] = [[1,g.root],[2,g.root]]
        g.reset_state(state)
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertEqual(g.reads["pulls/1"],0)
        g = GitHub().published()
        g.refs[w.BATCH] = "d"*40
        g.change = replace("branches/main/protection",dict(enforce_admins=dict(enabled=False)))
        with self.assertRaises(w.Hold):
            g.tick()
        self.assertEqual(g.reads["branches/main/protection"],1)

    def test_recovery_rejects_mismatch_before_a_new_write(self):
        for bad in ("parent","head","control","batch capacity","squash capacity"):
            g = self.lost("git/refs" if bad=="batch capacity" else "pulls/1/merge")
            state = g.read()
            if bad=="parent":
                g.commits[g.refs["main"]]["parents"] = []
            if bad=="head":
                proof = state["pending"]["proof"]
                proof["head"] = "f"*40
                next(iter(g.checks.values()))[0]["external_id"] = w.hashlib.sha256(w.encode(proof)).hexdigest()
            if bad=="control":
                state["active"]["control"] = "f"*40
            g.reset_state(state,rows=128 if "capacity" in bad else 0)
            with self.subTest(bad=bad), self.assertRaises(w.Hold) as held:
                g.tick()
            if "capacity" in bad:
                self.assertEqual(str(held.exception),"journal capacity")
            elif bad=="control":
                self.assertFalse(any("check-runs" in path for verb,path in g.calls))
            else:
                self.assertEqual(g.reads["pulls/1"],0)
                if bad=="head":
                    self.assertFalse(any("actions/" in path for verb,path in g.calls))

    def test_ref_readback_precedes_any_other_request(self):
        for branch, call in [(w.CONTROL,("PATCH","git/refs/heads/"+w.CONTROL)),
                             (w.BATCH,("POST","git/refs"))]:
            g = GitHub()
            if branch == w.CONTROL:
                g.tick("prove-control")
            else:
                g.ready().tick()
            self.assertEqual(g.calls[g.calls.index(call)+1],
                             ("GET","git/matching-refs/heads/"+branch))

    def test_unreachable_commit_must_have_expected_parent(self):
        g = GitHub().ready()
        g.change = replace("git/commits",dict(sha=g.root))
        train = w.Train("fake",7,g.root)
        train.mode = "hosted"
        train.batch, train.control, train.state_ref = None,g.refs[w.CONTROL],g.refs[w.STATE]
        with patch.object(w.http.client,"HTTPSConnection",g.connection), patch.object(w,"transport",w.Transport()):
            with self.assertRaises(w.Hold):
                train.new_commit(g.commits[g.root]["tree"]["sha"],g.root,"wrong parent")

    def test_overlong_verified_prefix(self):
        g = GitHub().published()
        g.tick()
        state = g.read()
        active = state["active"]
        active["landed"].append([42,g.root])
        train = w.Train("fake",7,g.refs["main"])
        train.control, train.writer = g.refs[w.CONTROL],23
        train.pins = [tuple(row) for row in g.order]
        with patch.object(w.http.client,"HTTPSConnection",g.connection), patch.object(w,"transport",w.Transport()):
            with self.assertRaises(w.Hold):
                train.verify(active)

    def test_wrong_parent_never_enters_in_memory_prefix(self):
        g = self.lost("pulls/1/merge")
        g.commits[g.refs["main"]]["parents"] = []
        train = w.Train("fake",7,g.refs["main"])
        train.control, train.writer = g.refs[w.CONTROL],23
        train.pins = [tuple(row) for row in g.order]
        train.batch, train.state = g.refs[w.BATCH],g.read()
        with patch.object(w.http.client,"HTTPSConnection",g.connection), patch.object(w,"transport",w.Transport()):
            with self.assertRaises(w.Hold):
                train.record(train.state["pending"]["proof"])
        self.assertFalse(train.state["active"]["landed"])
