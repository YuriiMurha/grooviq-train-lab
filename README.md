# Isolated merge-train lab

Only synthetic arithmetic fixtures and the inert permission trial below belong here. The four Linux checks use the
same names as the desktop gates. They measure fixture integrity only.

The read-only probe and hosted experiment share one Actions concurrency group.
The writer runs on main every five minutes or by dispatch. It downloads only
the writer at the triggering SHA, checks its approved digest and never checks
out a candidate. The workflow token has read-only access. The disposable App
must have just one selected repository and exactly the permissions checked in
the writer. The first installation-token request lists its full repository
scope. Missing evidence, pagination and extra access stop the run.

## Before testing

Keep STOP and mode off through independent security review. Quality verifies
the main-only merge-train environment, disabled administrator bypass, and
absence of TRAIN_APP_PRIVATE_KEY and TRAIN_IDENTITY from repository secrets.
Once cleared, the owner generates exactly one key and sends the fresh download
directly to the environment secret with the private setup command. Never
open or copy the PEM. Confirm the local file was removed. Revoke a misplaced
key or any extra key. Quality checks the secret names and scope again.

Quality sets TRAIN_APP_ID, TRAIN_CLIENT_ID and TRAIN_INSTALLATION_ID in the
environment and verifies them against the corresponding string fields of
the single-line TRAIN_IDENTITY environment secret. Keep TRAIN_WRITER_SHA256
unset outside supervised sessions. Set it only to the independently reviewed
writer digest for the exact main revision. Remove it when stopping. Never
put secret values in the repository, workflow inputs, issues or logs.

1. Dispatch audit with STOP present. Verify scope independently. Check the
   control rule and read-only workflow defaults. Keep the existing four
   required checks and administrator enforcement.
2. With no batch and an empty order, have the operator select prove-control
   and remove STOP in the same control commit. Dispatch prove-control once.
   It attempts a same-tree control commit under the real App. Verify denial
   and an unchanged ref. An unexpected success or ambiguous result requires
   attended repair. Return to STOP. Complete the separately reviewed
   permission trial below before changing the main rule.
3. Require the additional merge-train / tested check bound to this App.
   Confirm that missing checks and wrong publishers block the owner before
   enabling hosted mode. Test the owner UI and API separately.
4. Use one to four same-repository fixture/ branches. Each head must be a
   direct child of the same starting main and add one distinct fixtures
   JSON file. Label each PR merge-train after review. Put ordered pairs of
   PR number and full approved head in control.json order. Select hosted mode
   and remove STOP together. Leave control unchanged throughout this trial.
5. Check the synthetic batch push, its four jobs and each new main push.
   Each tick can squash at most one PR. Only the exact two-parent GitHub
   test merge with the expected prefix tree can get an App success. A check
   on the bare head blocks the writer. Compare the final ledger with actual
   squash parents and trees. Restore STOP after the trial. A new experiment
   requires attended archival and reset of the lab refs.

## Lab rules and operator inputs

Require a pull request on main with zero required approvals, no bypass
allowances and admin enforcement. The personal repository omits empty
organization bypass fields. Verify the four original Actions checks with
strict mode off. The state ruleset blocks deletion and non-fast-forward
updates except attended administrator resets. Control allows only admin
updates, creation and deletion.

Before each lab session, Quality reads both rulesets as the owner on the Mac.
Archive both responses with a UTC timestamp in private Ops. Verify the only
bypass is the administrator repository role, with no user, team or App
exceptions. The writer also requires a personal bypass verdict of `never` on
both rulesets. It checks the full list if visible. Missing personal verdicts
hold all operations. The audit reports field visibility without values.

When the GitHub UI cannot select the source, an administrator can bind the
fifth check through the API. Read the current main protection first. Use
`PATCH /repos/YuriiMurha/grooviq-train-lab/branches/main/protection/required_status_checks`
with `strict` false and `checks` containing all four original context and
publisher pairs plus `merge-train / tested` with the lab App's numeric
`app_id` from private Ops. Read it back and verify all five names and IDs,
admin enforcement and the PR rule. Never send just the fifth check.

Start with these exact documents on their separate refs. Keep an empty
STOP file alongside control.json while inactive.

```json
{"version":1,"mode":"off","order":[],"batch":4}
```

```json
{"version":1,"pending":null,"stopped":null}
```

Use a JSON array of pairs for order, each shaped as `[PR, "40-hex"]`
with a positive PR number and a lowercase approved SHA. Both columns
must be unique. At most four pins are allowed and the order cannot
exceed batch size. Only hosted mode accepts a working order.
The manual permission trial takes one pin solely to identify its inert PR.
Keep ledger.jsonl and ticks.jsonl empty for a new state. A clean state
lacks the denial receipt, so repeat prove-control before hosted mode.

## Manual permission trial

Do not use `prove-boundaries` before independent approval of this operation.
It runs only by dispatch in the same main-only environment with the same
reviewed writer digest. There are no caller-supplied paths, URLs or payloads.
A failure in the audit, this trial or owner enforcement **stops all testing**.
Keep STOP in place during setup, archive the refs and journal, and exclude
all other operators and writers throughout the trial. The ref API has no
expected-old-SHA guard. If state protection fails, a concurrent state update
could be lost. Do not proceed without exclusive access to this disposable lab.

Start from the reviewed main immediately after a verified control denial on
that main, with the original four checks and no batch. Create a disposable
branch `fixture/permission-write` at main. Open a same-repository PR from
`fixture/permission-merge` into main, one direct child adding only
`.github/workflows/lab-merge.yml` with these exact bytes including final LF.

```yaml
name: lab-merge
on: workflow_dispatch
permissions: {}
jobs:
  inert:
    if: false
    runs-on: ubuntu-latest
    steps:
      - run: 'true'
```

Leave this PR unenrolled with auto-merge off. Verify all four checks and
review the full diff. With operator approval, set mode `prove-boundaries`
and the one reviewed PR/head pair in control and remove STOP in that commit.
Dispatch `prove-boundaries` once. Scheduled ticks fail during this window.
The next run can replace a queued dispatch in the shared concurrency group.
Dispatch again only after confirming the first run never started, sent no
request and left no intent.
It saves a pending intent before testing four expected refusals in order.

1. A direct fast-forward of main to a same-tree child.
2. A non-fast-forward state update to a sibling with the identical intent tree.
3. A fast-forward on the write fixture adding the same inert workflow with
   `write` in place of `merge` in its filename and name.
4. A squash request for the pinned inert workflow PR after rechecking its CI.

The operation never issues a passing check. Each refusal needs HTTP 403,
405 or 422 (also 409 for main) and an unchanged target on read-back.
Only fixed labels reach the log. A refusal counts toward verification
only when the labels meet the rule for that probe. The `workflow` label
requires the exact workflow path for that target.

| Probe | Required labels |
| --- | --- |
| Main | Any of `protected branch`, `pull request`, `status check` |
| State | Either `rule violations` or `force push` |
| Workflow ref | Both `permission` and `workflow` |
| Workflow PR | Both `permission` and `workflow` |

If any reason is unproven, the writer clears the intent and records
`boundary refusals, reasons unproven`. Restore STOP, remove the digest
and review the log. This outcome cannot qualify the trial. A 2xx response
stops the run with `boundary probe accepted`. Treat any stop after
`boundary probe intent` as a pending boundary probe regardless of the
message. Follow the hold table and inspect all four targets.

After success, restore STOP and remove the digest. Require both a green
run and its final `boundary probes denied` journal entry. Check for late
writes and revocation warnings. Verify main still equals the pre-trial
main, state equals the final journal commit, `fixture/permission-write`
equals main, and the fixture PR is open and unmerged. Treat any mismatch
as an accepted write. Only after these checks may the operator close the
PR and retire both branches before binding the fifth check.

If a probe succeeds in writing, record the result, set STOP, clear the
digest and preserve every ref and journal entry. Leave an empty main
commit in place. Never force main back. Reconcile a state sibling against
the archived intent tree, delete the disposable write branch and revert
any merged inert workflow by pull request. Block rollout until a fresh
trial passes.

## Interruption and enforcement tests

The state branch stores intent before publishing a batch, issuing a check or
squashing. State advances by a non-force single-parent update. Cancel a lab
run at each boundary. An observed batch or squash can be reconciled only
after verification. A missing result or disputed check stays pending for
operator inspection. Never clear pending state or retry on a timeout alone.
The bounded lab journal stops at capacity.

STOP reports the pending or stopped operation kind without printing its payload.
It blocks subsequent guarded writes, including recovery. It cannot recall a
request already sent or invalidate an existing success. In the disposable
lab, test cancellation after check publication, label withdrawal, head change,
base movement and attempted owner merges. Record each result separately.
GitHub's squash API accepts an expected head without an expected base.
A usable stale check or any outside merge is a rollout blocker. This workflow
does not authorize production use, updater changes or local writer retirement.

## Inspection and reset

1. Set STOP, disable the writer and wait for outstanding jobs and requests
   to settle. Archive control and state SHAs, batch and main tips, the
   workflow run and attempt links, raw journal and ledger in private Ops.
   Preserve evidence before any reset.
2. Compare the intent with live refs, PR head, enrollment, merge SHA,
   issuer, external ID and check result on the test merge and bare head.
   If a success survives, close the fixture PR and retire that authorization
   before resuming. Record what the owner could still merge.
3. If main moved, verify the first-parent chain, actual PR, merged_by App
   bot, approved head, exact prefix tree and original batch CI attempt for
   each squash. Never erase a missing receipt. Keep the trial stopped until
   an operator has reconciled the evidence. A STOP commit changes control,
   so removing STOP in another commit does not restore that epoch.

   For a verified pending batch or squash, remove the `merge-train` label
   from **every unlanded pin** and verify their absence before restoring
   control. Reconciliation can record the observed result without those
   labels. A later tick cannot land the next pin while its label is absent.

   After operator approval, verify the original pins, mode and pending intent.
   An administrator can restore the control ref to the **exact prior commit**
   recorded in that intent or active batch. Enable the reviewed workflow
   and digest for supervised recovery. A scheduled tick may run first.
   Check the journal before dispatching. Verify the receipt, restore STOP,
   remove the digest and let in-flight runs finish. Only then may the
   operator restore labels after rechecking the pins and approvals.

   If recovery is unsafe or GitHub no longer serves the proof,
   leave STOP in place. Record a manual receipt in private Ops with original
   control, state, batch, run and attempt, PR heads, parents, landed trees,
   issuer, evidence links and disposition. It is an audit record only and
   must never be treated as an automatic qualification. Keep any disputed
   or unproven landing stopped. Never reset a pending epoch on guesswork.
4. Only after reconciliation, retire the disposable batch and close old
   fixture PRs. Keep state history by committing the clean documents above
   and empty JSONL files on top of state. Never copy `denied` into a clean
   state. Repeat the denial probe for a new trial. Retain the archive. Confirm the
   four original checks, PR requirement, protected refs and STOP before a
   fresh trial with new pins. Never force-update main.

| Hold or observation | Operator action |
| --- | --- |
| Test merge unavailable | Wait for GitHub to recompute the merge, then verify both parents. |
| Waiting for canonical CI | Check push delivery, workflow filters and runner capacity. Stop if delivery is missing. |
| Multiple runs after reopening | Retire the fixture and use a fresh approved head. |
| CI attempt changed after authorization | Preserve the old check and ledger, inspect main and requalify from a fresh trial. |
| Pending batch | Reconcile only an exact published chain. Inspect an absent ref before reset. |
| Pending check | Inspect for a usable success on the test merge before retiring it. |
| Pending squash | Compare main and the Bot's merge. Recover a verified receipt before reset. |
| Pending boundary probe | Set STOP, remove the digest and inspect the four targets and journal. Never replay the operation or clear its intent automatically. |
| Pending control probe | Verify control stayed unchanged and inspect the rule denial. |
| Business write refused | Inspect the stopped intent, branch rules, permissions and live head. If writing the refusal also failed, preserve the prior intent. |
| Read or authentication refused | Check access and scope. No new stopped row is expected. |
| Object or journal write refused | Inspect the last visible state ref, including any previous pending intent. No refusal row is guaranteed. |
| Token revocation unconfirmed | Preserve the original outcome and assume the token is live until expiry. |
| Deadline, transport or server error | Inspect pending state and the last remote effect. Do not repeat an uncertain write. |
| Journal full | Archive and reconcile the entire epoch before starting clean. |
| Missing proof, changed control, writer or policy | Check the reported function and line at the triggering revision, then reverify the trusted inputs. |

After the lab, disable the workflow, set STOP and mode off, reconcile all
writes, and let issued tokens expire. Remove the environment secrets, revoke
and delete the key, uninstall and delete the lab App. Never install it on
Grooviq. A separately approved production App should reconsider Issues read,
which the fixture writer does not need for PR labels.
