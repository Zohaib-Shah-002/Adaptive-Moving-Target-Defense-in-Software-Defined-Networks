PHASE 2 FULL EVALUATION V1
==========================

Purpose
-------
Complete missing measurements for the existing SDN-MTD policies. This package
copies the reviewed response-queue source snapshot into a new directory and
adds evaluation code. It does not replace or tune the detector, mutation
scheduler, forwarding rules, host-change budget, or queue algorithm.

Installation
------------
Save install_phase2_full_evaluation.py in ~/Downloads, then:

  cd ~/MTD_SDN
  python3 ~/Downloads/install_phase2_full_evaluation.py --project "$HOME/MTD_SDN"
  /usr/bin/python3 scripts/mtd/phase2_full_evaluation_v1/run_evaluation.py --check

The installer verifies the existing reviewed response-queue source snapshot.
If it differs, installation stops and lists the changed filenames. Do not
disable that check: provide the changed files for review instead.

The new directory is scripts/mtd/phase2_full_evaluation_v1/. Original source
and experiment folders are preserved. Existing Phase 2 port 6660 and bridge
names are reused only after checking that those resources are unused. Stop any
existing Phase 2 run normally first. No global Mininet cleanup is performed.

FIRST LAPTOP RUN: VALIDATE ONLY
------------------------------
  mkdir -p logs
  set -o pipefail
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_full_evaluation_v1/run_evaluation.py --validate \
    --seed 20261104 \
    2>&1 | tee "logs/phase2_full_validate_$(date -u +%Y%m%dT%H%M%SZ).log"

This runs two matched 115-second trials: static and queued selective. Each uses
the same public fast-scan schedule, HTTP offer schedule, ping schedule and TCP
offer schedule. Measurement time is 3 minutes 50 seconds, plus startup,
cleanup, analysis and figure generation. Send the final terminal output and
the new session's analysis/verification.json for review before a long campaign.

Passing validation means the instrumentation is working. It does not require
MTD to improve security or preserve every TCP connection. HTTP, ping and TCP
failures remain measurements. The static validation must demonstrate at least
one completed fresh-server TCP transfer to each protected server.
It also verifies at least one received ping per server and ARP observation of
all three protected MAC identities in the static validation.
The static TCP service scanner must also verify all three server identities.

DETECTOR FIXTURES (AFTER VALIDATION REVIEW)
-----------------------------------------
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_full_evaluation_v1/run_evaluation.py --detector --repeats 1

Five observe-only fixtures take 126 seconds of measurement time per repetition:
  benign_services: normal HTTP to three servers, labelled benign.
  benign_inventory: a legitimate administrative ARP sweep, labelled benign.
  fast_horizontal: a fast ARP sweep from h5, labelled reconnaissance.
  paced_horizontal: one address every .6 s from h5, labelled reconnaissance.
  vertical_ports: 200 TCP ports on one initial VIP, labelled reconnaissance.

Observe-only interval is 3600 s, so no scheduled fallback occurs in these short
fixtures. Labels and fixture schedules are not sent to the controller. The
current 12-destination/2-second detector can alert on benign broad inventory
and miss paced or vertical scans. These outcomes are retained, not converted
into validation failures. The fixture mix is artificial and does not establish
deployment-wide detection accuracy. Attack precision/recall/FPR use episodes
as the unit. Delay starts at the first actual stimulus and is conditional on
detection. No automatic threshold tuning occurs.

FULL CAMPAIGN (ONLY AFTER REVIEW)
--------------------------------
  sudo env -u PHASE1_VIP_REUSE_TEST /usr/bin/python3 -u \
    scripts/mtd/phase2_full_evaluation_v1/run_evaluation.py --campaign \
    --policies all --profiles fast --repeats 3 --seed 20261104

Eight policies x three repetitions x 180 s = 72 measurement minutes for one
profile. Both --profiles fast,paced require 144 measurement minutes. Setup,
drain, cleanup and analysis take additional time. --plan is a read-only preview.
Use --policies with comma-separated names to select a smaller approved subset.

Policies: static, periodic_10s, periodic_30s, periodic_60s, adaptive_all,
selective_no_budget, selective_budget_legacy, selective_budget_queue.
Default reuse delays are 5,10,20,30 s. --threshold and --window are explicit
configuration parameters; defaults remain 12 and 2. If thresholds are studied,
select them using separate calibration data and freeze them before final tests.

What is measured
----------------
HTTP: identity-verified requests from h1, one per protected server per second.
Offers stop three seconds before trial end. HTTP latency is conditional on
success; failures remain in availability. Mapping-distribution delay is excluded.

ICMP: one echo request per server per second from h6, through its current VIP.
Packet loss = (transmitted-received)/transmitted. Unparseable or harness-timed-out
ping output fails instrumentation; it is not silently treated as network loss.
RTT averages use successful ping observations only.

TCP: h2 sends 3-second iperf3 transfers at 8-second launch intervals, rotating
h3/h4/h8. Each attempt starts a new owned one-off iperf3 server on real-IP port
5201. ss must verify that exact process PID owns its listener. Client timeout
is bounded and every receiver is stopped after its test. Completion requires
successful client/server exit and valid receiver JSON. Throughput uses server
receiver Mbit/s for completed transfers only. Always report completion too.
This does not add TCP-session preservation to the mutation mechanism.

Host discovery: before each original TCP scan batch, h5 sends one raw ARP
request per public target. The raw worker has only its local interface/IP and
the public target list. It never reads the controller mapping or workload
labels. Fast ARP sends use .005 s spacing, with a .3 s reply window. Paced
batches retain the original .6 s public target-launch spacing.

The controller measurement adapter records mapping snapshots and change begin/
end times. Analysis uses these records to define current-VIP ground truth.
For each probe, a response is a positive prediction and a mapped VIP is an
actual positive. TP/FP/TN/FN, precision, recall, accuracy and coverage are saved.
If that address is involved in a VIP change during its reply window, the
observation is ambiguous and excluded from the confusion matrix. Counts and
coverage remain visible. A wrong-MAC response is still IP responsiveness;
protected MAC identity recall is separately reported, not hidden in accuracy.

The discovery universe is 100 possible VIPs with three protected servers. It
does not measure concealment of all eight permanent host addresses. Many
true negatives can make accuracy appear high. Report precision/recall and
unique protected-MAC identity recall as well. Stable ARP MACs can reveal server
identity despite IP mutation. Do not equate VIP obsolescence with hidden hosts.

Security reuse: original TCP service discovery, HTTP identity verification and
5/10/20/30-second same-identity delayed reuse are retained. Conditional reuse
denominators vary by policy. Active probes can themselves trigger the defender.

Overhead: controller CPU (100%=one logical core), RSS MiB, managed FlowMods,
mutation events, scan/fallback host changes and queue wait events are retained.
The inherited budget limits scan-triggered host changes, not maximum-age
fallback changes. Shared-process RSS can be affected by run order.

Protocol changes and interpretation
-----------------------------------
Additional ARP, ping and iperf traffic changes workload and detector observations.
This is a NEW matched campaign. Do not pool it with Phase 1, the seven-policy
Phase 2C campaign, or the earlier queue campaign. Each policy receives the same
offered workload within a profile/repetition. Completed traffic can differ.
A scheduling seed reproduces scan phases, target order and trial order. It does
not seed SystemRandom VIP choices; actual mappings are retained.

Current rule-based detection does not cover every attack. This remains an
independent implementation inspired by published SDN-MTD work, not an exact
reproduction of Xu et al.'s CNN detector or three-level hopping method.

Result files and graphs
-----------------------
Every run prints SESSION. All new evidence is under:
  results/phase2_full_evaluation_v1/full_validate_<timestamp>/
  results/phase2_full_evaluation_v1/full_detector_<timestamp>/
  results/phase2_full_evaluation_v1/full_campaign_<timestamp>/

Each trial retains configuration/window state, HTTP records, ping_samples.csv,
tcp_samples.csv, raw_ping/, raw_tcp/, host_discovery/ raw packet-derived records,
host_discovery_observations.csv, host_identity_recall.csv, Nmap XML, discovered
endpoints, delayed reuse, CPU/RSS samples, forwarding snapshots and validation.
runtime/ retains mutation/detection/queue journals and measurement_events.jsonl.
Session metadata records exact sources, tool versions and the workload protocol.

Analysis independently reconciles new metrics against the saved raw outputs,
then writes analysis/configuration_statistics.csv, analysis/trial_values.csv,
analysis/verification.json, captions and actual-measurement figures in PNG/SVG.
Means are unweighted trial means. Error bars are sample standard deviation when
n>1, not confidence intervals. Missing values are blank, never substituted zero.
No result or graph claims that a policy must outperform another policy.
Detector sessions produce episode tables, precision/recall/FPR and a count plot.

To regenerate analysis from one completed session:
  /usr/bin/python3 scripts/mtd/phase2_full_evaluation_v1/analyze_evaluation.py \
    results/phase2_full_evaluation_v1/<exact-session-name>

Dependencies and limitations
----------------------------
Use the already working system Python/Mininet and .venv-ryu310 environment.
Required commands: ovs-vsctl, ovs-ofctl, curl, nmap, tc, ip, ping, iperf3, ss.
System Python also needs numpy and matplotlib for figures. No psutil, CNN
training libraries or new controller platform is required.

Offline tests use isolated fixtures and mocks, never real experimental results.
They test parsers, packet formats, ground-truth joins, scheduling, missing-data
rules, inherited policy behaviour, listener ownership and process cleanup.
Live Mininet/OVS/Ryu integration must still pass --validate on the laptop.
The development environment does not validate those live networking results.

No report, presentation or PDF is generated by this package.
