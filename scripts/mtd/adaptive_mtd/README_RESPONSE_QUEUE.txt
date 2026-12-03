PHASE 2 RESPONSE-QUEUE REVISION v1

PURPOSE AND SCOPE
This is a separate, testable revision of the audited Phase 2C selective policy.
It is not an implementation of Xu's CNN or Kim's connection-management method.
No claim of improved security, lower CPU use, TCP continuity or novelty is made.
The new policy has been tested offline. Live Ryu/Mininet validation must be run
on your Ubuntu machine before a comparative campaign.

WHAT THE CODE REVIEW FOUND
In selective_policy.py, fresh_evidence() drops classified current-VIP evidence
after the two-second detector window. due() checks cooldown and budget later.
A classified exposure can therefore be forgotten while response is blocked,
even though its VIP remains unchanged. This is a concrete code behavior and a
reproducible offline regression case; it is not proof that this mechanism
explains every failed security outcome in the historical campaign.

WHAT CHANGES
- A maximum of three pending records: one per protected host/current VIP.
- Evidence is admitted only through the original ARP/SYN diversity classifier.
- A classified exposure remains pending until its VIP changes, it is serviced,
  or the trial ends. A short detector-window expiry does not erase it.
- due() reconsiders pending work on the existing 100-ms controller loop, so a
  new scan or alert is not needed when cooldown/budget capacity returns.
- The original most-recent-hit ordering and host-ID tie break are retained.
- Per-host cooldown, the rolling scan-response budget and maximum VIP age stay
  unchanged. Fallback can bypass the scan budget, exactly as in the baseline,
  and remains separately counted. Budget means host changes, not transactions.
- Identical partial OpenFlow updates, barriers, rollback and shutdown adapter.
- Queue admission, waiting, service, response-target misses and pending-at-end
  state are saved. A 30-second response target is diagnostic, not a guarantee
  or an attacker-success deadline. Clock is monotonic; wall time is for logs.

WHAT DOES NOT CHANGE
No new CNN, detector threshold, observation window, host topology, address
pool, client load, attacker schedule access or forwarding algorithm is added.
The detector does not know which host is the attacker. Evaluator discovery
success and workload labels are never inputs to the policy. This revision
does not fix slow-scan detection: the original 12 destinations / 2 seconds
threshold can miss paced scanning. Benign high-fanout traffic can also alert;
representative detector precision/recall testing remains necessary.

IMPORTANT EXPECTATION
The original scan-response budget stays 3 host changes per 30 seconds in the
campaign. Retaining deferred work can INCREASE actual mutations/FlowMods versus
the old policy because previously forgotten work now runs. Lower cost and
equivalent security are goals to test, not promised outcomes. Under sustained
scanning the finite budget may be insufficient, and newest-hit priority can
delay old pending work; target misses and pending-at-end records must be kept.

FILES AND PRESERVATION
Install target: scripts/mtd/phase2_response_queue_v1/
Results: results/phase2_response_queue_v1/queue_validate_* or queue_campaign_*
The package contains exact frozen copies of the 15 Phase 2C source/manifest
files used as parents, plus new queue policy, controller adapter, runner,
offline tests, and explicit ARP instrumentation fixture. Parent files are not
patched. Their manifests and this revision's source hashes are checked.
Phase 1, the original comparison folder, advanced controller 6656 and AgentNet
are not edited. This revision reuses the dedicated comparison infrastructure:
controller 6660, DPIDs 41/42/43, p2cs41..43 and p2ch1..8. Therefore run it only
when the old comparison is stopped. Preflight refuses occupied resources;
there is no global mn -c, broad pkill or deletion of existing bridges/results.

INSTALL AND CHECK (INSTALL AS YOUR NORMAL USER)
cd ~/MTD_SDN
python3 ~/Downloads/install_phase2_response_queue.py --project "$HOME/MTD_SDN"
/usr/bin/python3 scripts/mtd/phase2_response_queue_v1/run_response_queue.py --check

Offline-only alternative, with no Mininet/Ryu dependency check:
python3 scripts/mtd/phase2_response_queue_v1/run_response_queue.py --offline

NEXT: SHORT LIVE INSTRUMENTATION VALIDATION
cd ~/MTD_SDN
mkdir -p logs
set -o pipefail
sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
  scripts/mtd/phase2_response_queue_v1/run_response_queue.py --validate \
  2>&1 | tee "logs/phase2_queue_validation_$(date -u +%Y%m%dT%H%M%SZ).log"

Four windows total 102 seconds, plus initialization/cleanup. The checks are:
1. Benign requests cause no early mutation/alert.
2. Legacy policy mutates h4, then budget-defers h3 and does not service it.
3. Queue policy mutates h4, retains h3 and services h3 after budget refill,
   after its last classified packet is older than two seconds.
4. Per-host maximum-age fallback still works.
Exact partial update counts, legitimate connectivity, absence of failed
mutations, queue drain and expected shutdown are also checked. HTTP failures
are retained, not required to be zero. Unsuccessful checks fail the validation.

The deliberately artificial fixture sends 12 inactive-pool ARP requests and
then one request to a known current target VIP. It uses the mapping ONLY to
exercise a specific mechanism. This is not a reconnaissance-effectiveness
experiment. It is isolated from the campaign attacker, which is inherited
unchanged and receives only its public target plan. Do not combine these
instrumentation numbers with security campaign results.

Only after reviewing a successful validation, run the focused comparison:
sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
  scripts/mtd/phase2_response_queue_v1/run_response_queue.py --campaign \
  --profiles fast --repeats 3 --seed 20261105 --reuse-delays 5,10,20,30

Defaults: periodic_30s, selective_budget_legacy, selective_budget_queue.
Nine trials x 180 seconds = 27 minutes of measurement, plus overhead.
Use --profiles paced for a separate paced comparison (same duration).
Use --policies all only if all eight configurations are needed: static,
P10/P30/P60, adaptive-all, selective nonbinding, legacy budget and queue budget.
The full eight-policy fast matrix is 24 trials = 72 measurement minutes.
Policy/profile ordering is shuffled; common schedules and target orders are
paired within repetition/profile. Seed 20261105 was not used in the audited
fast campaign; it controls workload scheduling, not SystemRandom VIP choices.

EVIDENCE SAVED
- metadata.json: status, parameters, policy engines, source hashes, seed,
  platform, actual timing and cleanup errors.
- runtime/: state/control files, mutation/detection/target-evidence journals,
  and new queue_events.csv. No historical runtime directory is reused.
- Per campaign trial: raw Nmap XML and command metadata, HTTP responses,
  identity verification, separate 5/10/20/30-second reuse records, controller
  CPU/RSS, before/after state and final switch-flow snapshots.
- summary.csv and campaign configuration_statistics.csv use trial-level
  means and sample SD. This is descriptive; no equivalence/significance claim.
- queue_validation.json is mechanism validation, not a policy ranking.
- Partial data, failure traceback and actual cleanup status survive failures.

PREDECLARED ANALYSIS RULES FOR THIS REVISION
1. Mechanism success: deferred current-VIP exposure is serviced after capacity
   returns without a fresh classified packet, while obeying the rolling cap.
2. Main ablation: compare queued and legacy budgets under contemporaneous,
   paired loads. All other detector/budget/forwarding parameters stay fixed.
3. Security: report verified services per planned/completed sweep, every reuse
   age's attempts/successes, trial mean/SD, pooled fractions and censoring.
   Also report successful reuse events per planned sweep; do not hide discovery
   differences by reporting only percentages conditional on discovery.
4. Initial engineering screen against contemporaneous P30: mean managed
   FlowMods lower; mean HTTP availability within 0.5 percentage points; and
   no worse observed mean conditional reuse at each prespecified age. Report
   discovery yield and per-sweep reuse alongside this screen. The 0.5-point
   availability tolerance is a declared design choice, not a professor
   requirement or a statistical noninferiority margin. Passing the screen is
   not evidence of universal superiority; failure must be reported.
5. Preserve failed HTTP requests, unfinished work and response-target misses.
   Undefined reuse (no discoveries) stays undefined, not zero percent.
6. Do not tune on the new campaign and then call that same campaign held out.
   Any further tuning requires a separately frozen policy and unseen workloads.
7. This revision does not establish throughput, ICMP loss, TCP continuity,
   detector accuracy, larger-topology scalability or novelty. Those are
   separate evaluations; fewer FlowMods alone do not establish lower CPU use.

REINSTALLATION
An identical installation is a no-op. A differing existing destination causes
the installer to stop, not overwrite it. Original source mismatches also stop
installation, so share the mismatch rather than bypassing the source guard.
