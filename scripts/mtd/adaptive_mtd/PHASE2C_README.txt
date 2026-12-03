PHASE 2C — PAIRED SECURITY EVALUATION, SAME MUTATION POLICY

This update adds five files alongside the audited phase2_comparison_v1 package.
It does not overwrite the existing runner, controller, detector, policy, forwarding
implementation, manifests or historical measurements. It verifies their original
source hashes before installation and execution. No policy parameter is tuned to
make the pilot's five-second result look better.

WHAT CHANGES

1. Reuse probes at 5, 10, 20 and 30 seconds after each successful identity
   verification. Actual ages and dispatch delays are recorded. Every age remains
   scheduled even if an earlier attempt fails; VIP reassignment may make later
   reachability non-monotonic. Same-server identity is required, not just HTTP 200.
2. Separate worker pools for scanning, identity verification and delayed reuse.
   A long scan cannot occupy the sole thread and postpone an age probe unnoticed.
3. Public scan schedules and target permutations paired across policies within
   each profile/repetition. They are generated without controller mappings, and
   are excluded from controller configuration requests.
4. Three repetitions stratify the first scan over a full 60-second phase cycle.
   Later fast scans include jitter. Trial order is separately randomized.
5. A truly paced destination-launch profile in addition to fast scanning. Slowing
   only TCP port timing could leave an initial burst of ARP queries unchanged.
6. Explicit acknowledged shutdown. Normal trial configuration delegates to the
   original controller. All mutation-loop operations are inherited or identical;
   the only extra loop branch is the acknowledged-shutdown gate. Unexpected
   disconnection still halts the controller. This is checked offline and live.

FILES ADDED

  run_phase2c.py          Evaluation runner, schedules, reuse and statistics.
  phase2c_controller.py   Lifecycle adapter around the unchanged original app.
  test_phase2c.py         Offline protocol and lifecycle checks.
  phase2c_manifest.json  Original-source and new-file SHA-256 values.
  PHASE2C_README.txt      This protocol and usage guide.

Existing policy/forwarding sources remain the algorithm reference. The adapter
does not implement new selection, detection, budget, TCP continuity or VIP logic.
An AST comparison verifies the mutation loop is identical except for its initial
shutdown branch. Measured disconnects are still errors; cleanup errors are not hidden.

INSTALL AND READ-ONLY CHECK

Download install_phase2c.py into Downloads, then:

  cd ~/MTD_SDN
  python3 ~/Downloads/install_phase2c.py --project "$HOME/MTD_SDN"
  /usr/bin/python3 scripts/mtd/phase2_comparison_v1/run_phase2c.py --check

The installer only adds missing files. Identical existing copies are accepted;
different existing new files or changed baseline sources stop installation. It
does not start a network. The runner performs the same dependency/Ryu checks,
43 original policy/cutover checks and 22 new Phase 2C checks before any live run.

FIRST LIVE VALIDATION — RUN THIS BEFORE A CAMPAIGN

  cd ~/MTD_SDN
  mkdir -p logs
  set -o pipefail
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_comparison_v1/run_phase2c.py --validate \
    --reuse-delays 5,10,20,30 --seed 20261103 \
    2>&1 | tee "logs/phase2c_validation_$(date -u +%Y%m%dT%H%M%SZ).log"

Two 115-second instrumentation trials:
  - Static with one paced sweep of all 100 public VIPs.
  - Selective-budgeted with three fast sweeps of the same public VIP pool.

Measurement time is 230 seconds; allow about five minutes with setup/cleanup.
The two different workloads deliberately exercise both code paths. They are NOT
a static-versus-selective comparison. Each has 336 scheduled legitimate requests
(112 per server), identities and all selected age cohorts where discovery succeeds.
Final shutdown must be acknowledged, switch state must drain, and no unexpected
HALTED entry may appear. Inspect the validation output before larger runs.

REPEATED CAMPAIGNS — AFTER VALIDATION AND PARAMETER FREEZE

Example fast-profile campaign:

  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_comparison_v1/run_phase2c.py --campaign \
    --profiles fast --repeats 3 --reuse-delays 5,10,20,30 --seed 20261103

Seven configurations x three repetitions x 180 seconds = 63 minutes of
measurement per profile, plus setup/cache reset/cleanup. Paced alone is another
63 minutes. --profiles fast,paced runs both, totaling 126 measurement minutes.
Use persistent logging as in validation. Do not start a full campaign merely to
repeat a known instrumentation failure.

The seven configurations remain static, periodic 10/30/60 seconds, adaptive-all,
selective with a nonbinding budget, and selective with budget 3 host changes/30 s.
Fallback changes bypass the scan budget and are counted separately, as before.

Reuse ages can be configured with --reuse-delays, e.g. 3,7,15. They must be unique,
increasing integer seconds in 1–30. Default ages and all other policy parameters
should be frozen before the evaluation; do not select them after inspecting which
values make one policy look best. Scheduling seeds do not seed SystemRandom VIPs.

SCAN PROFILES AND FAIRNESS

Fast: three full-pool Nmap TCP-connect sweeps. The first phase is in 8–28, 28–48
or 48–68 seconds for repetitions 1, 2 or 3; the other two start about 20 and 40
seconds later with recorded jitter. Target order is shuffled independently of VIP
assignment, identically across policies for each repetition.

Paced: one full-pool sweep, launching one single-destination Nmap operation every
0.6 seconds (about 1.67 new destinations/second) using a bounded process pool.
Identity verification follows each completed operation, not only the end of the
whole minute-long sweep. Actual target launches and Nmap outputs are retained.
Validation rejects bunched destination launches with gaps below 0.4 seconds.
This is a controlled slower scan, not a claim to cover every stealthy/distributed
scan. ARP retries and reuse probes also affect observed destination diversity.

Fast and paced profiles have different process counts and scan opportunities.
Compare policies WITHIN each profile/repetition. They do not isolate scan rate as
the only differing attacker factor, and scanner CPU competition differs by profile.
Their results must not be pooled into one undocumented security percentage.

Both profiles know only the public pool 10.0.0.100–199 and ports 8003/8004/8008.
They never refresh stale VIPs from the controller. Nmap -Pn assumes host-up status;
report verified service discovery, not that status as host-discovery accuracy.
Nmap timeouts, XML process completion and per-target batches remain separate records.

Reuse probes are ACTIVE network traffic, visible to the defender, and can themselves
affect subsequent decisions. These are age-conditioned reuse outcomes under the
specified workload, not passive survival measurements. Four probes from one
discovery, repeated endpoint tuples and observations within a trial are correlated.
Use trials as the unit of variation; do not treat every request as an independent
experimental repetition or claim a general attack-success probability.

METRICS, DATA AND ACCEPTANCE

Results are stored beneath the existing results/phase2_comparison_v1 directory as
phase2c_validate_<UTC> or phase2c_campaign_<UTC>. The original pilot remains unchanged.
Port 6660, switches p2cs41–p2cs43 and host names are reused only after conflict checks;
do not run the old and new comparison simultaneously. No global cleanup is invoked.

Each trial has HTTP records, scanner sweep/batch records, raw XML and command
metadata, identity discoveries, all delayed outcomes, controller-load samples,
configuration, snapshots, before/after states, worker status and validation.
The controller retains detection, target-evidence and mutation decision journals.
Session metadata includes exact source hashes and all paired schedules. Shutdown
acknowledgement and final state are saved independently of the measured windows.

summary.csv separates each reuse age's attempts, successes, undefined percentages,
censored jobs and actual age/launch delay. It never reports zero percent when the
denominator is zero. Configuration statistics report per-trial means, sample SD
when at least two defined trials exist, and defined/total trial counts. A trial
with no verified discoveries has undefined conditional reuse, not perfect defense.

Unperformed jobs are censored, not network failures. Validation requires no such
censoring, complete planned scan sweeps, matching scheduled HTTP counts, reached
servers, no controller error and age-probe dispatch delay below one second. It
does not require zero HTTP failures, zero discoveries or any improvement in security.
Partial/censored records remain saved when instrumentation fails. Probe and scan
launch delays must be reviewed even in passing runs.

Legitimate load remains one scheduled HTTP request per second per server from h1,
with bounded concurrent requests so one timeout does not serialize all later offers.
Current-VIP lookup is the same trusted oracle assumption as the audited pilot.
No secure DNS/address distribution is introduced. Static real-IP neighbor entries
are retained; only VIP-pool neighbor entries in owned hosts are reset between trials.

This stage covers security reuse, HTTP and controller/flow overhead. It does not
add iperf throughput, ICMP loss/RTT, packet captures, detector precision/recall against
a representative benign dataset, or established-TCP continuity. Those remain
separate evaluations. The controller process is reused across trials; gradual RSS
growth must not be interpreted as causal per-policy memory-efficiency differences.

No policy advantage or novelty is guaranteed. Preserve negative results and assess
the declared security/cost trade-off before deciding on an algorithm change.
