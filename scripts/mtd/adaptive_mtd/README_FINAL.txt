SDN MTD FINAL CANDIDATE V1
=========================

This is a complete runnable candidate for the next matched evaluation. It is
not a guarantee of superior security, deployment-wide detection accuracy, or
TCP session continuity. Live Mininet validation remains necessary on Ubuntu.

Install and check
-----------------
Download install_phase2_final.py to ~/Downloads, then:

  cd ~/MTD_SDN
  python3 ~/Downloads/install_phase2_final.py --project "$HOME/MTD_SDN"
  /usr/bin/python3 scripts/mtd/phase2_final_v1/run_final.py --check

The installer creates scripts/mtd/phase2_final_v1/. It verifies the reviewed
original queue source, copies a complete separate package, and refuses to
overwrite a different existing target. Phase 1, all earlier Phase 2 code and
all experimental data remain preserved. It includes the ARP metadata-sidecar
filename repair that was validated on your laptop.

Detector design
---------------
The original detector remains available as --detector-profile legacy.
The default --detector-profile multiscale_v1 adds:

  Fast horizontal: 12 distinct destination IPs within 2 seconds.
  Slow horizontal: 20 distinct destination IPs within 30 seconds.
  Vertical: 20 distinct TCP destination ports on one IP within 10 seconds.

Only 10.0.0.100-199 is observed, per physical ingress edge. ARP request targets
and SYN-without-ACK destinations feed horizontal detection. Actual TCP
destination ports feed vertical detection. Retransmissions to the same port
do not increase its diversity. No scanner identity, workload label or future
schedule is a classifier input. State is bounded to 100 pool IPs/edge and 256
ports/IP; old observations expire.

These thresholds are explicit engineering settings, not statistically proven
optima. They address the observed fast, .6-second paced and single-IP port-scan
fixtures. Slower, distributed or other out-of-scope scans can still evade them.

A legitimate inventory sweep and a malicious sweep may have identical traffic
patterns. Both can trigger alerts. No hardcoded h7 exemption, attacker label,
hidden allowlist, or automatic relabelling is used to make the result look good.
Treat alerts as reconnaissance indicators, not proof of malicious intent.

Target evidence must postdate that server's current VIP assignment. Old probes
to an unused address are not reused as evidence after it becomes a new VIP.
Old/new VIP port caches are invalidated at cutover. This change is part of the
new detector integration and is explicitly included in this version.

The original mutation budget, cooldown, maximum-age fallback, forwarding and
pending-response queue are reused. Queue scheduling/retention methods are
compared with the original AST in offline tests. The scan budget still limits
scan-triggered host changes, while maximum-age fallback is not charged to it.

FIRST: validate the revised integration
---------------------------------------
  mkdir -p logs
  set -o pipefail
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_final_v1/run_final.py --validate --seed 20261104 \
    2>&1 | tee "logs/phase2_final_validate_$(date -u +%Y%m%dT%H%M%SZ).log"

Two 115-second trials (3 min 50 s measurement): static and queued selective,
both using the revised detector and identical public scan/workload schedules.
This checks actual HTTP, ICMP, TCP, ARP discovery, delayed reuse, controller
load and mutation/forwarding records. Static must show that the three service,
ping, ARP and fresh-server TCP paths work. Mutation-related service or transfer
failures remain measurements, not automatically a failed policy assertion.

SECOND: compare original and revised detector on the same fixture types
----------------------------------------------------------------------
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_final_v1/run_final.py --detector \
    --detector-profile both --repeats 1 --seed 20261104 \
    2>&1 | tee "logs/phase2_final_detectors_$(date -u +%Y%m%dT%H%M%SZ).log"

Ten labelled episodes (4 min 12 s measurement), in seeded randomized order:
normal services, benign inventory, fast horizontal, paced horizontal and
vertical scans for each detector. Observe-only mode prevents mutations and
uses a 3600-second fallback interval. Each detector's TP/FP/TN/FN, precision,
recall, FPR and detection delay are reported separately. The benign-inventory
false-alarm case is retained. One repetition is an instrumentation pilot,
not a statistically conclusive comparison. Use --repeats 3 for repeated
detector evaluation (12 min 36 s measurement).

Confirm these outputs before starting the long comparison. A successful run
means correct experiment execution. It does not require the candidate to win.

FINAL MATCHED CAMPAIGN
----------------------
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_final_v1/run_final.py --campaign \
    --policies all --profiles fast,paced --repeats 3 --seed 20261104 \
    2>&1 | tee "logs/phase2_final_campaign_$(date -u +%Y%m%dT%H%M%SZ).log"

Eight policies x two profiles x three repeats x 180 s = 144 measurement
minutes, plus initialization, drain and analysis. For fast only, use
--profiles fast (24 trials, 72 measurement minutes). All policies in one
campaign use the SAME detector profile, by default the revised detector:
static, periodic_10s, periodic_30s, periodic_60s, adaptive_all,
selective_no_budget, selective_budget_legacy, selective_budget_queue.
Here legacy in selective_budget_legacy means the original evidence-retention
policy, not the detector. Detector engine is a separate explicit field.

--plan previews the campaign without network actions. --policies accepts a
comma-separated subset. --detector-profile legacy can run the same measurement
protocol with the original detector as a separate campaign. Do not pool engines
or historical campaigns. Every actual mapping and exact source hash is saved.
The schedule seed does not seed SystemRandom VIP selection.

Metrics and evidence
--------------------
All results are under results/phase2_final_v1/final_<mode>_<timestamp>/.
Each trial has its own configuration, raw outputs, parsed rows and checks.

  HTTP availability and successful response latency: h1, 3 scheduled offers/s.
  ICMP loss and RTT: h6, one echo/server/second, fresh current VIP per probe.
  TCP: h2, 3-second iperf3 attempts every 8 s, rotating servers. Every attempt
    uses a new one-off receiver whose listener PID is verified. Report the
    attempted/completed counts beside completed-test server receiver Mbit/s.
  ARP host discovery: actual public-pool request/reply observations, joined
    to controller mapping-change timestamps. TP/FP/TN/FN, precision, recall,
    accuracy and stable-ground-truth coverage are saved. Cutover-ambiguous
    observations are marked explicitly. Protected MAC identity recall is
    separate; VIP obsolescence is not the same as hiding host identities.
  Security reuse: identity-verified TCP/HTTP discovery followed by reuse after
    5, 10, 20 and 30 seconds. Report conditional denominators and actual ages.
  Controller workload: CPU (100%=one core), RSS, managed FlowMods, mutation
    and queue journals. Shared-process RSS can have run-order effects.

ARP, ping, iperf and active reuse probes affect the network and detector. This
is a new matched workload. Compare policies within this campaign, not by
combining rows with Phase 1 or earlier Phase 2 datasets. Legitimate clients use
current mappings; mapping-distribution latency is excluded. The scanner reads
only its public scan plan. This is not an exploitation or DoS evaluation.

After each completed session, analysis/ contains verified tables, per-trial
values, captions and PNG/SVG graphs computed from saved actual measurements.
All new ping/TCP summaries are checked against native outputs and command
metadata. Detector graphs are separated by engine. Means are unweighted trial
means; error bars are sample SD for n>1, not confidence intervals. Missing
values stay blank. Failed transfers are not assigned fabricated throughput.
No PDF, report or presentation is created.

Dependencies and operational notes
----------------------------------
Use /usr/bin/python3 and the existing .venv-ryu310 environment. Required tools
and Python libraries are checked by --check. No CNN, training dataset, psutil,
new controller platform or internet access is required to run the experiments.
The same dedicated Phase 2 port 6660 and p2cs41/42/43 are used only when free.
Only runner-owned resources are stopped. No global mn -c/pkill cleanup occurs.
Results from sudo runs are returned to the invoking user's ownership.

Offline tests are fixtures, not experimental results. Live checks on Ubuntu
remain necessary. This is an independent research prototype inspired by the
literature; it is not an exact reproduction of Xu et al.'s CNN-based method.
Novelty, superiority and acceptable performance must be argued from the
completed measurements and stated criteria, not assumed from implementation.
