# Isolated merge-train lab

Only synthetic arithmetic fixtures belong here. The four Linux checks use the
same names as the desktop gates. They measure fixture integrity only.

The read-only probe and hosted experiment share one Actions concurrency group.
The writer runs on main every five minutes or by dispatch. It downloads only
the writer at the triggering SHA, checks its approved digest and never checks
out a candidate. The workflow token has read-only access. The disposable App
must have just one selected repository and exactly the permissions checked in
the writer. The first installation-token request lists its full repository
scope. Missing evidence, pagination and extra access stop the run.

## Before testing

Keep STOP and mode off through independent security review. Do not generate a
key before approval. Use the main-only merge-train environment with bypass
disabled. Pin the reviewed writer digest in TRAIN_WRITER_SHA256. The protected
variables TRAIN_APP_ID, TRAIN_CLIENT_ID and TRAIN_INSTALLATION_ID must match
the corresponding string fields of the single-line TRAIN_IDENTITY environment
secret. This keeps plain values out of the runner's step environment display.
TRAIN_APP_PRIVATE_KEY is a separate environment secret. Never put values in
the repository, workflow inputs, issues or logs.

1. Dispatch audit with STOP present. Verify scope independently. Check the
   control rule and read-only workflow defaults. Keep the existing four
   required checks and administrator enforcement.
2. With no batch and an empty order, have the operator select prove-control
   and remove STOP in the same control commit. Dispatch prove-control once.
   It attempts a same-tree control commit under the real App. Verify denial
   and an unchanged ref. An unexpected success or ambiguous result requires
   attended repair. Return to STOP before changing the main rule.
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

## Interruption and enforcement tests

The state branch stores intent before publishing a batch, issuing a check or
squashing. State advances by a non-force single-parent update. Cancel a lab
run at each boundary. An observed batch or squash can be reconciled only
after verification. A missing result or disputed check stays pending for
operator inspection. Never clear pending state or retry on a timeout alone.
The bounded lab journal stops at capacity.

STOP blocks subsequent guarded writes, including recovery. It cannot recall a
request already sent or invalidate an existing success. In the disposable
lab, test cancellation after check publication, label withdrawal, head change,
base movement and attempted owner merges. Record each result separately.
GitHub's squash API accepts an expected head without an expected base.
A usable stale check or any outside merge is a rollout blocker. This workflow
does not authorize production use, updater changes or local writer retirement.
