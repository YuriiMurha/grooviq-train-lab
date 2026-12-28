"""Small in-memory REST server for the disposable lab. No Train methods replaced."""
import base64
import copy
import http.client
import json
import os
from collections import Counter
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

import writer as w
from test_writer import digest, policy, run_data


class Response:
    will_close = False

    def __init__(self, status, data, link):
        self.status, self.data, self.link = status, data, link

    def getheader(self, name):
        return self.link

    def read(self, limit):
        return b"" if self.data is None else w.encode(self.data)[:limit]


class GitHub:
    def __init__(self, count=1):
        self.commits, self.trees, self.blobs = {}, {}, {}
        self.refs, self.pulls, self.runs, self.jobs, self.checks = {}, {}, {}, {}, {}
        self.calls, self.connections = [], []
        self.reads = Counter()
        self.latency = self.elapsed = 0
        self.write_latency = None
        self.intercept = lambda method, path, body: None
        self.change = lambda path, data: None
        self.link = None
        self.denial = "GH013: Repository rule violations"
        self.root = self.commit(self.tree({"fixtures":self.tree({"sample.json":self.file("sample.json", "{}")}),
                                          "README.md":self.file("README.md", "trusted")}), [])
        self.refs["main"] = self.root
        self.reset_state(dict(version=1, pending=None, stopped=None))
        self.control("prove-control", [])
        self.order = []
        for n in range(1, count+1):
            name = f"fixture-{n}.json"
            added = self.file(name, '{"a":1,"b":2,"sum":3}')
            head = self.commit(self.extend(self.root, name, added), [self.root])
            self.order.append([n, head])
            self.pulls[n] = dict(number=n, draft=False, state="open", merged=False, auto_merge=None,
                                 base=dict(ref="main",repo=dict(id=w.LAB_ID)),
                                 head=dict(sha=head, ref=f"fixture/{n}",repo=dict(id=w.LAB_ID)),
                                 labels=[dict(name="merge-train")])
            self.add_run(head, f"fixture/{n}", n)

    def file(self, name, content):
        key = digest(content)
        self.blobs[key] = content.encode()
        return dict(path=name, sha=key, type="blob", mode="100644", size=len(self.blobs[key]))

    def tree(self, rows):
        entries = [dict(path=k, type="tree", mode="040000", sha=v) if isinstance(v,str) else v
                   for k,v in sorted(rows.items())]
        key = digest(entries)
        self.trees[key] = {r["path"]:r for r in entries}
        return key

    def commit(self, root, parents, message=""):
        key = digest([root,parents,message])
        self.commits[key] = dict(sha=key, tree=dict(sha=root), parents=[dict(sha=p) for p in parents])
        return key

    def content(self, ref):
        return self.trees[self.commits[self.refs[ref]]["tree"]["sha"]]

    def read(self, filename="state.json"):
        raw = self.blobs[self.content(w.STATE)[filename]["sha"]]
        return json.loads(raw) if filename.endswith(".json") else [json.loads(r) for r in raw.splitlines()]

    def reset_state(self, state, rows=0, receipts=0):
        self.refs[w.STATE] = self.commit(self.tree({
            "state.json":self.file("state.json",json.dumps(state)),
            "ticks.jsonl":self.file("ticks.jsonl","{}\n"*rows),
            "ledger.jsonl":self.file("ledger.jsonl","{}\n"*receipts)}), [])

    def control(self, mode, order, stop=False):
        doc = dict(version=1,mode=mode,batch=4,order=order)
        rows = {"control.json":self.file("control.json",json.dumps(doc))}
        if stop:
            rows["STOP"] = self.file("STOP","")
        self.refs[w.CONTROL] = self.commit(self.tree(rows), [])

    def extend(self, parent, name, item):
        root = self.trees[self.commits[parent]["tree"]["sha"]].copy()
        files = self.trees[root["fixtures"]["sha"]].copy()
        files[name] = item
        root["fixtures"] = self.tree(files)
        return self.tree(root)

    def add_run(self, head, branch, n=None):
        run, jobs = run_data(head,branch,"pull_request" if n else "push")
        rid = len(self.runs)+1
        run.update(id=rid, pull_requests=[dict(number=n)] if n else [])
        for j in jobs["jobs"]:
            j["run_id"] = rid
        self.runs[head] = run
        self.jobs[rid] = jobs

    def merge(self, n):
        head = self.pulls[n]["head"]["sha"]
        files = self.trees[self.commits[head]["tree"]["sha"]]
        name = f"fixture-{n}.json"
        item = self.trees[files["fixtures"]["sha"]][name]
        parent = self.refs["main"]
        return self.commit(self.extend(parent,name,item),[parent,head])

    def get(self, path, query):
        key = path.split("/")[-1]
        if path == "/app":
            return dict(id=7,owner=dict(id=w.OWNER),permissions=w.PERMISSIONS,slug="lab")
        if path == "/app/installations":
            return [dict(id=8,app_id=7,account=dict(id=w.OWNER),target_type="User",
                         suspended_at=None,repository_selection="selected",permissions=w.PERMISSIONS)]
        if path == "/installation/repositories":
            return dict(total_count=1,repositories=[dict(id=w.LAB_ID,full_name=w.LAB,owner=dict(id=w.OWNER))])
        if path == "/users/lab%5Bbot%5D":
            return dict(id=23,type="Bot",login="lab[bot]")
        if path == "":
            return dict(id=w.LAB_ID,full_name=w.LAB,default_branch="main",allow_squash_merge=True,
                        allow_rebase_merge=False,allow_merge_commit=False)
        if path == "branches/main/protection":
            return policy()
        if path.startswith("rulesets/"):
            control = key == "30707937"
            ref = w.CONTROL if control else w.STATE
            kinds = ["creation","update","deletion"] if control else ["non_fast_forward","deletion"]
            return dict(enforcement="active",target="branch",
                        conditions=dict(ref_name=dict(include=["refs/heads/"+ref],exclude=[])),
                        current_user_can_bypass="never",
                        rules=[dict(type=t) for t in kinds])
        if path.startswith("git/matching-refs/heads/"):
            name = path.split("/",3)[3]
            return [dict(ref="refs/heads/"+k,object=dict(type="commit",sha=v))
                    for k,v in self.refs.items() if k.startswith(name)]
        if path.startswith("git/commits/"):
            return self.commits[key]
        if path.startswith("git/trees/"):
            return dict(sha=key,truncated=False,tree=list(self.trees[key].values()))
        if path.startswith("git/blobs/"):
            return dict(sha=key,encoding="base64",content=base64.b64encode(self.blobs[key]).decode())
        if path.startswith("pulls/"):
            n = int(key)
            pr = self.pulls[n].copy()
            if not pr["merged"]:
                pr["merge_commit_sha"] = self.merge(n)
            return pr
        if path.startswith("actions/workflows/"):
            rows = [r for h,r in self.runs.items() if h == query["head_sha"][0]]
            return dict(total_count=len(rows), workflow_runs=rows)
        if path.startswith("actions/runs/"):
            rid = int(path.split("/")[2])
            return self.jobs[rid] if key=="jobs" else next(r for r in self.runs.values() if r["id"]==rid)
        if path.startswith("commits/"):
            rows = self.checks.get(path.split("/")[1],[])
            return dict(total_count=len(rows),check_runs=rows)
        raise AssertionError(path)

    def mutate(self, path, body):
        if path == "/app/installations/8/access_tokens":
            assert body == {}
            return 201, dict(token="installation",permissions=w.PERMISSIONS)
        if path == "/installation/token":
            return 204, None
        if path == "git/trees":
            rows = self.trees[body["base_tree"]].copy()
            for item in body["tree"]:
                name = item["path"]
                if name.startswith("fixtures/"):
                    name = name.split("/")[1]
                    files = self.trees[rows["fixtures"]["sha"]].copy()
                    files[name] = dict(item,path=name,size=len(self.blobs[item["sha"]]))
                    rows["fixtures"] = self.tree(files)
                else:
                    rows[name] = self.file(name,item["content"])
            return 201, dict(sha=self.tree(rows))
        if path == "git/commits":
            return 201, dict(sha=self.commit(body["tree"],body["parents"],body["message"]))
        if path == "git/refs/heads/"+w.CONTROL:
            assert body["force"] is False
            return 422, dict(message=self.denial)
        if path == "git/refs/heads/"+w.STATE:
            assert body["force"] is False
            assert self.commits[body["sha"]]["parents"] == [dict(sha=self.refs[w.STATE])]
            self.refs[w.STATE] = body["sha"]
            return 200, {}
        if path == "git/refs":
            assert body["ref"] == "refs/heads/"+w.BATCH and w.BATCH not in self.refs
            self.refs[w.BATCH] = body["sha"]
            self.add_run(body["sha"],w.BATCH)
            return 201, {}
        if path == "check-runs":
            row = dict(body,id=91,app=dict(id=7))
            self.checks.setdefault(body["head_sha"],[]).append(row)
            return 201,row
        if path.startswith("pulls/"):
            n = int(path.split("/")[1])
            pr = self.pulls[n]
            assert body == dict(sha=pr["head"]["sha"], merge_method="squash")
            merge = self.merge(n)
            assert merge in self.checks
            tip = self.commit(self.commits[merge]["tree"]["sha"],[self.refs["main"]], "squash")
            self.refs["main"] = tip
            self.add_run(tip,"main")
            pr.update(merged=True,state="closed",merged_by=dict(type="Bot",id=23),merge_commit_sha=tip)
            return 200,dict(merged=True,sha=tip)
        raise AssertionError(path)

    def connection(self, host, timeout):
        assert host == "api.github.com"
        api = self
        class Socket:
            sock = None
            closed = False
            def close(self):
                self.closed = True
            def request(self, method, url, data, headers):
                assert not self.closed
                split = urlsplit(url)
                path = split.path.removeprefix(w.ROOT).lstrip("/") if url.startswith(w.ROOT) else split.path
                self.path = path
                body = json.loads(data) if data else None
                api.elapsed += api.latency if method == "GET" or api.write_latency is None else api.write_latency
                api.calls.append((method,path))
                self.reply = api.intercept(method,path,body)
                if self.reply is None:
                    if method == "GET":
                        api.reads[path] += 1
                        self.reply = (200,api.get(path,parse_qs(split.query)))
                    else:
                        self.reply = api.mutate(path,body)
                api.connections.append((self,method))
            def getresponse(self):
                status, value = copy.deepcopy(self.reply)
                api.change(self.path,value)
                return Response(status,value,api.link)
        return Socket()

    def tick(self, operation="tick", **overrides):
        self.calls, self.connections, self.elapsed, self.reads = [], [], 0, Counter()
        env = dict(GITHUB_REPOSITORY=w.LAB,GITHUB_REPOSITORY_ID=str(w.LAB_ID),
                   GITHUB_REF="refs/heads/main",GITHUB_RUN_ATTEMPT="1",GITHUB_SHA=self.refs["main"],
                   GITHUB_EVENT_NAME="workflow_dispatch",OPERATION=operation,IDENTITY_MATCH="true",
                   TRAIN_APP_PRIVATE_KEY="fake",GITHUB_RUN_ID="37",
                   TRAIN_IDENTITY=json.dumps(dict(TRAIN_APP_ID="7", TRAIN_INSTALLATION_ID="8",
                                                  TRAIN_CLIENT_ID="fakeclientid")))
        env.update(overrides)
        with patch.dict(os.environ,env,clear=True), patch.object(w,"jwt",return_value="auth"), \
                patch.object(http.client,"HTTPSConnection",self.connection), \
                patch.object(w.time,"monotonic",lambda:self.elapsed), patch.object(w,"transport",w.Transport()):
            w.transport.started, w.transport.deadline = 0,195
            return w.run()

    def ready(self):
        self.tick("prove-control")
        self.control("hosted",self.order)
        return self

    def published(self):
        self.ready().tick()
        return self
