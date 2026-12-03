# SDN-Based Moving Target Defense

## 1. Project Overview

This project implements and evaluates static, periodic,
and adaptive Moving Target Defense (MTD) using Software
Defined Networking (SDN).

The proposed mechanism combines multiscale scan detection,
selective virtual IP mutation, persistent exposure queues,
mutation cooldowns, and mutation-budget constraints.

## 2. Project Structure

- scripts/mtd/periodic_mtd: Baseline implementation.
- scripts/mtd/adaptive_mtd: Adaptive MTD implementation.
- results/Phase_1_Final: Original baseline results.
- results/Phase_2_Final: Original adaptive MTD results.
- environment: Dependencies, installation script and patch.

## 3. Software Requirements

- Ubuntu 24.04 LTS
- Mininet 2.3.0
- Open vSwitch 3.3.9
- Ryu 4.34
- OpenFlow 1.3
- Python 3.10.22 for Ryu
- Python 3.12.3 for experiments and analysis
- uv package and environment manager

Detailed dependency versions are recorded in environment/.

## 4. Installation

Install uv before running the setup script.

From a fresh project extraction:

    bash environment/setup.sh

The setup script installs dependencies, creates Python
environments and applies the Ryu compatibility patch.

## 5. Implementation Verification

Run dependency and offline checks:

    /usr/bin/python3 -B scripts/mtd/periodic_mtd/run_phase1.py --check

    /usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --check

Run automated unit tests:

    cd scripts/mtd/adaptive_mtd
    ../../../.venv-analysis/bin/python -B -m unittest discover -s . -p 'test_*.py'

Return to the project root before running experiments.

## 6. Short Live Validation

Baseline validation:

    sudo /usr/bin/python3 -B scripts/mtd/periodic_mtd/run_phase1.py --smoke

Adaptive validation:

    sudo /usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --validate

These tests verify implementation functionality.
They are not formal research comparisons.

## 7. Reproduce Baseline Experiments

    sudo /usr/bin/python3 -B scripts/mtd/periodic_mtd/run_phase1.py --duration 180 --repeats 3 --seed 20261102

Configurations:
- Static
- Periodic MTD: 10 seconds
- Periodic MTD: 30 seconds
- Periodic MTD: 60 seconds

Total: 12 trials.

Expected duration: approximately 36-40 minutes.

## 8. Reproduce Adaptive MTD Experiments

Inspect the campaign plan before execution:

    /usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --plan --profiles fast,paced --repeats 3 --seed 20261104

Run the formal campaign:

    sudo /usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --campaign --profiles fast,paced --repeats 3 --seed 20261104 --detector-profile multiscale_v1 --threshold 12 --window 2 --slow-window 30 --slow-threshold 20 --port-window 10 --port-threshold 20 --reuse-delays 5,10,20,30

Eight configurations, two scan profiles and three
repetitions produce 48 experimental trials.

Expected duration: approximately 145-155 minutes.

## 9. Detector Evaluation

    sudo /usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --detector --detector-profile both --repeats 3 --seed 20261104 --threshold 12 --window 2 --slow-window 30 --slow-threshold 20 --port-window 10 --port-threshold 20

Total: 30 labelled detector episodes.

Expected duration: approximately 13-15 minutes.

## 10. Proposed MTD Parameters

- Fast horizontal detection: 12 destinations in 2 seconds.
- Slow horizontal detection: 20 destinations in 30 seconds.
- Vertical detection: 20 ports in 10 seconds.
- Mutation cooldown: 5 seconds.
- Scan-triggered mutation budget: 3 host changes per 30 seconds.
- Maximum-age fallback: 60 seconds.
- Queue response target: 30 seconds.

Maximum-age fallback mutations are not charged to the
scan-triggered mutation budget.

## 11. Original Experimental Data

Baseline:
    results/Phase_1_Final/data/formal_12run

Adaptive:
    results/Phase_2_Final/data/main_48_trials

Detector:
    results/Phase_2_Final/data/detector_30_episodes

Original metadata, raw measurements, source snapshots,
statistical summaries and research figures are preserved.

## 12. Reproduce Baseline Figures

    .venv-analysis/bin/python "results/Phase_1_Final/phase 1 exp figures/scripts/build_phase1_figures.py" --source results/Phase_1_Final/data/formal_12run --out reproduced_baseline

## 13. Reproduce Adaptive Figures

Work on separate dataset copies to preserve original evidence:

    mkdir -p reproduced_adaptive
    cp -a results/Phase_2_Final/data/main_48_trials reproduced_adaptive/
    cp -a results/Phase_2_Final/data/detector_30_episodes reproduced_adaptive/

    .venv-analysis/bin/python scripts/mtd/adaptive_mtd/analyze_final.py reproduced_adaptive/main_48_trials

    .venv-analysis/bin/python scripts/mtd/adaptive_mtd/analyze_final.py reproduced_adaptive/detector_30_episodes

## 14. Reproduce Adaptive Tables

    mkdir -p reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas

    cp -a results/Phase_2_Final/Report_Ready_Evidence/08_Methodology_Formulas/Verified_Source_Data reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas/

    cp results/Phase_2_Final/Report_Ready_Evidence/08_Methodology_Formulas/build_phase2_tables.py reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas/

    .venv-analysis/bin/python reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas/build_phase2_tables.py

## 15. Reproducibility and Validation

- 188,862 original experimental files checksum-verified.
- 213 automated unit tests passed.
- Baseline numerical calculations reproduced identically.
- All seven adaptive research tables reproduced identically.
- Adaptive statistical CSV files reproduced identically.
- Both implementations passed independent live validation.

Regenerated image files may differ in graphical rendering.
New live measurements may vary with hardware, operating
system, scheduling and network timing.

The complete automated installer has passed syntax
validation but has not been tested on a separate machine.

## 16. Experimental Scope and Safety

Execute network experiments only in an authorized,
isolated Mininet testbed.

Do not run global Mininet cleanup commands when other
network projects are active.

Legitimate clients use current VIP mappings. Mapping
distribution delay is not included in the baseline
measurements.

Host discovery measures responsiveness of the VIP pool,
not concealment of every physical host.

Historical manifests document the original consolidation.
Supplementary pilots are excluded from this package.

