
# Adaptive Moving Target Defense in Software-Defined Networks

<p align="center">
  <img src="https://img.shields.io/badge/Language-Python-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/Platform-Ubuntu-E95420?style=for-the-badge&logo=ubuntu&logoColor=white">
  <img src="https://img.shields.io/badge/Network-Mininet-blue?style=for-the-badge">
  <img src="https://img.shields.io/badge/Controller-Ryu-green?style=for-the-badge">
  <img src="https://img.shields.io/badge/OpenFlow-1.3-orange?style=for-the-badge">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Phase_1-12_Trials-blue">
  <img src="https://img.shields.io/badge/Phase_2-48_Trials-blue">
  <img src="https://img.shields.io/badge/Detector-30_Episodes-purple">
  <img src="https://img.shields.io/badge/Unit_Tests-213_Passed-success">
  <img src="https://img.shields.io/badge/Reproducibility-Verified-success">
</p>

---

## Table of Contents

- [Project Overview](#1-project-overview)
- [Research Motivation](#2-research-motivation)
- [Research Objectives](#3-research-objectives)
- [Related Work and Research Gap](#4-related-work-and-research-gap)
- [Key Contributions](#5-key-contributions)
- [System Architecture](#6-system-architecture)
- [Network Environment](#7-network-environment)
- [Phase 1: Static and Periodic MTD](#8-phase-1-static-and-periodic-mtd)
- [Phase 2: Proposed Adaptive MTD](#9-phase-2-proposed-adaptive-mtd)
- [Experimental Design](#10-experimental-design)
- [Performance Evaluation](#11-performance-evaluation)
- [Experimental Results](#12-experimental-results)
- [Repository Structure](#13-repository-structure)
- [Complete Research Dataset](#14-complete-research-dataset)
- [Software Requirements](#15-software-requirements)
- [Installation](#16-installation)
- [Running the Project](#17-running-the-project)
- [Reproducing the Experiments](#18-reproducing-the-experiments)
- [Reproducing Figures and Tables](#19-reproducing-figures-and-tables)
- [Reproducibility Verification](#20-reproducibility-verification)
- [Experimental Scope and Limitations](#21-experimental-scope-and-limitations)
- [Project Status](#22-project-status)

---

## 1. Project Overview

This project presents an experimental implementation and evaluation of Moving Target Defense (MTD) in Software-Defined Networks (SDN).

Moving Target Defense is a cybersecurity technique that dynamically changes network properties to make it more difficult for attackers to discover, track, and repeatedly access protected network resources.

In conventional networks, IP addresses remain unchanged for long periods. An attacker can discover these addresses through network scanning and reuse the collected information later.

Our project addresses this problem by dynamically changing the virtual IP addresses (VIPs) of protected hosts while maintaining their original physical IP addresses.

The project consists of two major phases:

| Phase | Description |
|---|---|
| Phase 1 | Implementation and evaluation of static networking and fixed-interval periodic MTD |
| Phase 2 | Development and evaluation of an adaptive, scan-aware, budget-constrained MTD mechanism |

The complete framework is implemented using Python, Mininet, Open vSwitch, Ryu, and OpenFlow.

---

## 2. Research Motivation

Traditional periodic MTD changes network addresses at fixed time intervals, regardless of whether suspicious activity is present.

Frequent mutation can improve security by reducing the lifetime of information collected by attackers. However, it can also introduce additional controller processing, OpenFlow updates, communication overhead, and temporary service disruption.

Less frequent mutation reduces resource consumption but provides attackers with more time to reuse previously discovered information.

This creates an important research problem:

> How can an SDN-based MTD mechanism dynamically respond to suspicious network activity while controlling resource consumption and maintaining legitimate network performance?

Our proposed approach addresses this problem through adaptive detection, selective mutation, persistent exposure tracking, and mutation-budget management.

---

## 3. Research Objectives

The main objectives of this project are:

1. Implement an SDN-based network supporting virtual IP mutation.
2. Compare static networking with periodic Moving Target Defense.
3. Investigate the effect of different mutation intervals.
4. Evaluate the security and resource-consumption trade-off.
5. Detect different network scanning behaviors.
6. Develop an adaptive MTD mechanism that responds to suspicious activity.
7. Selectively mutate exposed network hosts instead of unnecessarily changing every protected host.
8. Control mutation frequency through budget and cooldown constraints.
9. Preserve pending mutation requests using a persistent exposure queue.
10. Evaluate security, network performance, and controller overhead through reproducible experiments.

---

## 4. Related Work and Research Gap

Existing Moving Target Defense approaches commonly use periodic IP address mutation to reduce the usefulness of information collected through network reconnaissance.

The initial stage of our project was motivated by the following research work:

- [Initial reference paper — Engineering, Technology & Applied Science Research](https://etasr.com/index.php/ETASR/article/view/4316/2562)

Our baseline implementation investigates periodic mutation using multiple mutation intervals rather than relying on a single fixed interval.

The second stage extends this investigation by considering adaptive responses to different scanning behaviors.

### Research Gap

Fixed-interval mutation does not directly consider:

- Whether suspicious scanning activity is currently occurring.
- Which protected hosts have been exposed.
- Whether sufficient mutation resources are available.
- Whether previously detected exposure remains unresolved.
- How different scanning behaviors affect the effectiveness of the defense.

Our proposed mechanism integrates these considerations into a single experimental SDN-based framework.

The complete academic literature review and comparison with supporting research will be presented in the accompanying research report.

---

## 5. Key Contributions

### Static and Periodic MTD Implementation

A functional SDN-based testbed supporting static IP mapping and periodic virtual IP mutation at multiple intervals.

### Multiscale Scan Detection

Detection of suspicious scanning activity using multiple observation windows, including fast horizontal scanning, slower horizontal scanning, and vertical port scanning.

### Selective Virtual IP Mutation

Mutation decisions that prioritize exposed protected hosts instead of always mutating every host.

### Budget-Constrained Defense

A mutation-budget mechanism that controls scan-triggered host changes within a defined time window.

### Persistent Exposure Queue

A queue that retains pending exposure information when immediate mutation is prevented by resource constraints.

### Maximum-Age Fallback

A time-based fallback mechanism that prevents protected virtual addresses from remaining unchanged indefinitely.

### Comprehensive Experimental Evaluation

The project includes 60 formal network trials and 30 detector evaluation episodes, supported by original measurements, statistical analysis, research figures, and reproducibility checks.

---

## 6. System Architecture

The system consists of a centralized SDN controller, OpenFlow-enabled switches, legitimate network clients, protected servers, and an internal scanning host.

```mermaid
flowchart TD
    A[Network Traffic] --> B[OpenFlow Switches]
    B --> C[Ryu SDN Controller]
    C --> D[Traffic Monitoring]
    D --> E[Multiscale Scan Detector]
    E --> F[Exposure Tracking]
    F --> G[Persistent Exposure Queue]
    G --> H[Mutation Policy]
    I[Budget and Cooldown Constraints] --> H
    J[Maximum-Age Fallback] --> H
    H --> K[Virtual IP Mutation]
    K --> L[OpenFlow Rule Updates]
    L --> B
    C --> M[Performance Measurements]
    M --> N[Experimental Results]
```

### Architecture Components

| Component | Function |
|---|---|
| Ryu controller | Centralized network control and MTD decision-making |
| Open vSwitch | Packet forwarding and OpenFlow rule execution |
| Scan detector | Identifies suspicious scanning behavior |
| Exposure tracker | Maintains information about exposed protected hosts |
| Exposure queue | Preserves pending mutation requests |
| Mutation policy | Determines which hosts should be mutated |
| Budget manager | Limits scan-triggered mutation activity |
| VIP manager | Maintains and updates virtual IP mappings |
| Measurement system | Records security, network, and controller metrics |

The diagram represents the functional architecture of the proposed mechanism.

---

## 7. Network Environment

The experiments are performed in an isolated Mininet network.

| Parameter | Configuration |
|---|---|
| Network emulator | Mininet |
| SDN controller | Ryu |
| Virtual switches | Open vSwitch |
| Control protocol | OpenFlow 1.3 |
| Number of switches | 3 |
| Number of hosts | 8 |
| Protected servers | h3, h4, h8 |
| HTTP client | h1 |
| TCP client | h2 |
| Internal scanning host | h5 |
| ICMP client | h6 |
| Virtual IP pool | 10.0.0.100–10.0.0.199 |
| Candidate virtual addresses | 100 |
| Simultaneously active protected VIPs | 3 |

The detailed experimental topology is created programmatically by the experiment runners.

### Threat Model

The scanning host operates inside the experimental network and can communicate with the public virtual IP pool.

It does not have access to the controller's current VIP mapping information.

Legitimate clients use current virtual IP mappings to access protected services.

The experiments investigate network reconnaissance and delayed reuse of discovered service endpoints.

---

## 8. Phase 1: Static and Periodic MTD

The first phase establishes the baseline performance of conventional static networking and fixed-interval Moving Target Defense.

### Static Networking

Protected virtual IP addresses remain unchanged throughout an experimental trial.

### Periodic Moving Target Defense

Protected virtual IP addresses are changed at predefined time intervals.

The following configurations are evaluated:

| Configuration | Mutation Interval | Repetitions |
|---|---:|---:|
| Static | No mutation | 3 |
| Periodic MTD | 10 seconds | 3 |
| Periodic MTD | 30 seconds | 3 |
| Periodic MTD | 60 seconds | 3 |

### Experimental Configuration

| Parameter | Value |
|---|---:|
| Total trials | 12 |
| Duration per trial | 180 seconds |
| Total measurement time | 36 minutes |
| Random seed | 20261102 |
| Nmap sweep interval | 23 seconds |
| TCP test interval | 17 seconds |
| TCP test duration | 3 seconds |

HTTP, ICMP, TCP measurements, and network reconnaissance are performed concurrently.

### Purpose of Phase 1

The purpose is to understand how mutation frequency affects:

- Security effectiveness.
- Service discovery.
- Previously discovered endpoint reachability.
- HTTP service availability.
- Network latency.
- TCP throughput and completion.
- Packet loss.
- Controller CPU and memory consumption.
- OpenFlow update overhead.

The results establish the baseline for developing the adaptive mechanism.

---

## 9. Phase 2: Proposed Adaptive MTD

The second phase introduces an adaptive MTD mechanism that considers suspicious activity, host exposure, and resource constraints.

Unlike conventional periodic mutation, the proposed mechanism does not rely exclusively on a fixed mutation timer.

### 9.1 Multiscale Scan Detection

Different scanning behaviors may not be detected effectively using a single observation window.

Our detector therefore considers multiple observation scales.

| Detection Mechanism | Observation Window | Threshold |
|---|---:|---:|
| Fast horizontal detection | 2 seconds | 12 destinations |
| Slow horizontal detection | 30 seconds | 20 destinations |
| Vertical port detection | 10 seconds | 20 ports |

These parameters are fixed during the formal evaluation. No automatic threshold tuning is performed.

### 9.2 Selective Mutation

When suspicious scanning activity is detected, the controller evaluates the available exposure information.

Instead of unnecessarily mutating every protected host, the selective policy prioritizes relevant exposed hosts.

### 9.3 Mutation Budget

Frequent mutation can introduce excessive controller and forwarding-rule overhead.

The proposed policy limits scan-triggered host changes using a mutation budget.

| Parameter | Value |
|---|---:|
| Scan-triggered mutation budget | 3 host changes |
| Budget window | 30 seconds |
| Mutation cooldown | 5 seconds |

Maximum-age fallback mutations are not charged to this scan-triggered mutation budget.

### 9.4 Persistent Exposure Queue

A detected exposure may not be immediately addressed because of mutation-budget or cooldown constraints.

The persistent queue retains pending exposure information so that eligible requests can be reconsidered later.

This prevents the policy from simply discarding all deferred exposure information.

### 9.5 Maximum-Age Fallback

A maximum-age fallback of 60 seconds provides a time-based mutation mechanism when applicable.

This complements the adaptive response mechanism.

### 9.6 Adaptive Decision Process

```mermaid
flowchart TD
    A[Observe Network Activity] --> B{Suspicious Scan Detected?}
    B -- No --> C[Check Maximum-Age Fallback]
    B -- Yes --> D[Identify Relevant Exposure]
    D --> E[Update Persistent Queue]
    E --> F{Budget and Cooldown Allow Mutation?}
    F -- Yes --> G[Select Eligible Hosts]
    F -- No --> H[Retain Pending Exposure]
    H --> F
    G --> I[Update Virtual IP Mapping]
    C --> J{Fallback Required?}
    J -- Yes --> I
    J -- No --> A
    I --> K[Update OpenFlow Rules]
    K --> L[Record Measurements]
    L --> A
```

This diagram provides a simplified functional representation of the adaptive policy.

---

## 10. Experimental Design

The project uses three major experimental evaluations.

| Evaluation | Configurations | Repetitions | Total |
|---|---:|---:|---:|
| Phase 1 | 4 | 3 | 12 trials |
| Phase 2 | 8 policies × 2 scan profiles | 3 | 48 trials |
| Detector evaluation | Labelled detection scenarios | Multiple | 30 episodes |

### Phase 2 Experimental Settings

| Parameter | Value |
|---|---:|
| Random seed | 20261104 |
| Duration per trial | 180 seconds |
| Number of policies | 8 |
| Scan profiles | Fast and paced |
| Repetitions | 3 |
| Total trials | 48 |
| Measurement duration | 144 minutes |
| Delayed endpoint reuse | 5, 10, 20, and 30 seconds |
| Queue response target | 30 seconds |

### Compared Defense Strategies

The evaluation includes static networking, periodic mutation, adaptive all-host mutation, selective mutation, budget-constrained selective mutation, and persistent-queue-based selective mutation.

The exact policy identifiers and configurations are preserved in the source code and original experimental metadata.

### Scan Profiles

- **Fast scanning:** Evaluates the response to concentrated reconnaissance activity.
- **Paced scanning:** Evaluates the response to more gradually distributed reconnaissance activity.

The experiment runner uses seeded schedules to support matched comparisons across policies.

### Detector Evaluation

The detector is independently evaluated using 30 labelled episodes.

The evaluation compares the legacy detector with the proposed multiscale detector.

---

## 11. Performance Evaluation

The project evaluates three major performance categories.

### Security Metrics

| Metric | Description |
|---|---|
| Host discovery | Responsiveness and discovery of protected VIPs |
| Service discovery | Identification of accessible protected services |
| Delayed endpoint reuse | Ability to reuse previously discovered service endpoints |
| Detection performance | Correct and incorrect detection outcomes |
| Mutation response | Defense response to recorded exposure |
| Queue behavior | Handling of deferred mutation requests |

### Network Performance Metrics

| Metric | Description |
|---|---|
| HTTP availability | Percentage of successful HTTP requests |
| HTTP latency | Response time of successful HTTP requests |
| TCP throughput | Achieved data transfer rate |
| TCP completion | Percentage of completed TCP tests |
| ICMP packet loss | Percentage of lost ICMP packets |
| ICMP RTT | Round-trip communication delay |

### Resource Consumption Metrics

| Metric | Description |
|---|---|
| Controller CPU | Processing consumption of the SDN controller |
| Controller memory | Resident memory consumption |
| Managed FlowMods | OpenFlow updates generated by the defense |
| Mutation count | Number of mutation events |
| Mutation duration | Time required to perform mutation |

### Metric Definitions

HTTP availability:

$$
A_{\mathrm{HTTP}} =
\frac{N_{\mathrm{successful}}}
{N_{\mathrm{requests}}}
\times 100
$$

Packet loss:

$$
L_{\mathrm{packet}} =
\frac{N_{\mathrm{sent}}-N_{\mathrm{received}}}
{N_{\mathrm{sent}}}
\times 100
$$

Delayed endpoint reuse:

$$
R_{\mathrm{reuse}}(\Delta t) =
\frac{N_{\mathrm{successful\ reuse}}(\Delta t)}
{N_{\mathrm{reuse\ attempts}}(\Delta t)}
\times 100
$$

TCP completion:

$$
C_{\mathrm{TCP}} =
\frac{N_{\mathrm{completed\ tests}}}
{N_{\mathrm{scheduled\ tests}}}
\times 100
$$

Controller FlowMod reduction relative to a reference:

$$
R_{\mathrm{FlowMod}} =
\frac{F_{\mathrm{reference}}-F_{\mathrm{proposed}}}
{F_{\mathrm{reference}}}
\times 100
$$

The exact measurement definitions, censoring rules, aggregation procedures, and supporting calculations are available in the complete experimental package.

---

## 12. Experimental Results

All figures presented below are generated from actual experimental measurements.

The complete repository contains 35 research figures and 11 numerical CSV files.

### 12.1 Phase 1 — Security Evaluation

<p align="center">
  <img src="results/Phase_1/figures/01_delayed_reachability.png" width="48%">
  <img src="results/Phase_1/figures/02_service_discovery.png" width="48%">
</p>

<p align="center">
  <em>Delayed endpoint reachability and service discovery under static and periodic MTD configurations.</em>
</p>

### 12.2 Phase 1 — Network Performance

<p align="center">
  <img src="results/Phase_1/figures/03_http_availability.png" width="48%">
  <img src="results/Phase_1/figures/04_http_latency.png" width="48%">
</p>

<p align="center">
  <img src="results/Phase_1/figures/11_tcp_throughput.png" width="48%">
  <img src="results/Phase_1/figures/06_packet_loss.png" width="48%">
</p>

<p align="center">
  <em>HTTP availability, latency, TCP throughput, and packet loss.</em>
</p>

### 12.3 Phase 1 — Controller Overhead

<p align="center">
  <img src="results/Phase_1/figures/07_controller_cpu.png" width="48%">
  <img src="results/Phase_1/figures/08_openflow_updates.png" width="48%">
</p>

<p align="center">
  <em>Controller processing and OpenFlow update overhead across mutation intervals.</em>
</p>

The complete Phase 1 evidence is available here:

- [Phase 1 Research Figures](results/Phase_1/figures)
- [Phase 1 Numerical Results](results/Phase_1/tables)

---

### 12.4 Phase 2 — Host Discovery

<p align="center">
  <img src="results/Phase_2/01_Host_Discovery/fast_mean_protected_mac_identity_recall_percent.png" width="48%">
  <img src="results/Phase_2/01_Host_Discovery/paced_mean_protected_mac_identity_recall_percent.png" width="48%">
</p>

<p align="center">
  <em>Protected host discovery under fast and paced scanning profiles.</em>
</p>

[View Host Discovery Results](results/Phase_2/01_Host_Discovery)

### 12.5 Phase 2 — Delayed Endpoint Reuse

<p align="center">
  <img src="results/Phase_2/02_Delayed_Endpoint_Reuse/fast_delayed_reuse.png" width="48%">
  <img src="results/Phase_2/02_Delayed_Endpoint_Reuse/paced_delayed_reuse.png" width="48%">
</p>

<p align="center">
  <em>Effectiveness of different defense policies against delayed reuse of previously discovered endpoints.</em>
</p>

[View Delayed Endpoint Reuse Results](results/Phase_2/02_Delayed_Endpoint_Reuse)

### 12.6 Phase 2 — HTTP Availability

<p align="center">
  <img src="results/Phase_2/03_HTTP_Availability_Latency/fast_http_availability_percent.png" width="48%">
  <img src="results/Phase_2/03_HTTP_Availability_Latency/paced_http_availability_percent.png" width="48%">
</p>

[View HTTP Performance Results](results/Phase_2/03_HTTP_Availability_Latency)

### 12.7 Phase 2 — TCP Performance

<p align="center">
  <img src="results/Phase_2/04_TCP_ICMP_Performance/fast_mean_completed_tcp_receiver_mbps.png" width="48%">
  <img src="results/Phase_2/04_TCP_ICMP_Performance/paced_mean_completed_tcp_receiver_mbps.png" width="48%">
</p>

[View TCP and ICMP Results](results/Phase_2/04_TCP_ICMP_Performance)

### 12.8 Phase 2 — Controller Overhead

<p align="center">
  <img src="results/Phase_2/05_Controller_Overhead/fast_managed_flowmods_sent.png" width="48%">
  <img src="results/Phase_2/05_Controller_Overhead/paced_managed_flowmods_sent.png" width="48%">
</p>

<p align="center">
  <em>Managed OpenFlow updates under different MTD policies and scanning profiles.</em>
</p>

[View Controller Overhead Results](results/Phase_2/05_Controller_Overhead)

### 12.9 Detector Performance

<p align="center">
  <img src="results/Phase_2/07_Detector_Performance/detector_episode_outcomes.png" width="75%">
</p>

<p align="center">
  <em>Detector outcomes across the labelled evaluation episodes.</em>
</p>

[View Detector Evaluation Results](results/Phase_2/07_Detector_Performance)

### 12.10 Complete Numerical Results

| Table | Description |
|---|---|
| Table 1 | [Host Discovery](results/Phase_2/01_Host_Discovery/Table_1_Host_Discovery.csv) |
| Table 2 | [Delayed Endpoint Reuse](results/Phase_2/02_Delayed_Endpoint_Reuse/Table_2_Delayed_Reuse.csv) |
| Table 3 | [HTTP Performance](results/Phase_2/03_HTTP_Availability_Latency/Table_3_HTTP_Performance.csv) |
| Table 4 | [Network Performance](results/Phase_2/04_TCP_ICMP_Performance/Table_4_Network_Performance.csv) |
| Table 5 | [Controller Overhead](results/Phase_2/05_Controller_Overhead/Table_5_Controller_Overhead.csv) |
| Table 6 | [Mutation Queue](results/Phase_2/06_Mutation_Queue/Table_6_Mutation_Queue.csv) |
| Table 7 | [Detector Performance](results/Phase_2/07_Detector_Performance/Table_7_Detector_Performance.csv) |

The complete numerical results should be used when comparing individual policies. No universal superiority claim is made solely from the displayed figures.

---

## 13. Repository Structure

```text
Adaptive-Moving-Target-Defense-in-Software-Defined-Networks/
│
├── README.md
├── .gitignore
│
├── scripts/
│   └── mtd/
│       ├── periodic_mtd/
│       │   ├── run_phase1.py
│       │   ├── phase1_controller.py
│       │   └── analyze_results.py
│       │
│       └── adaptive_mtd/
│           ├── run_final.py
│           ├── final_controller.py
│           ├── multiscale_detector.py
│           ├── multiscale_policy.py
│           ├── multiscale_queue.py
│           ├── selective_policy.py
│           ├── queued_policy.py
│           ├── phase2_forwarding.py
│           ├── live_measurements.py
│           ├── evaluation_metrics.py
│           ├── analyze_final.py
│           ├── final_manifest.json
│           └── Supporting modules and tests
│
├── environment/
│   ├── setup.sh
│   ├── requirements-controller.txt
│   ├── requirements-analysis.txt
│   ├── software_versions.txt
│   ├── system_packages.txt
│   └── patches/
│
├── results/
│   ├── Phase_1/
│   │   ├── figures/
│   │   └── tables/
│   │
│   └── Phase_2/
│       ├── 01_Host_Discovery/
│       ├── 02_Delayed_Endpoint_Reuse/
│       ├── 03_HTTP_Availability_Latency/
│       ├── 04_TCP_ICMP_Performance/
│       ├── 05_Controller_Overhead/
│       ├── 06_Mutation_Queue/
│       ├── 07_Detector_Performance/
│       └── 08_Methodology_Formulas/
│
└── docs/
    └── REPRODUCIBILITY.md
```

### Important Implementation Files

| File | Purpose |
|---|---|
| `run_phase1.py` | Executes static and periodic MTD experiments |
| `phase1_controller.py` | Implements baseline SDN control and mutation |
| `run_final.py` | Main adaptive MTD experiment runner |
| `final_controller.py` | Final adaptive SDN controller |
| `multiscale_detector.py` | Multiscale scan detection |
| `multiscale_policy.py` | Adaptive detection and policy integration |
| `multiscale_queue.py` | Multiscale queue-based response |
| `selective_policy.py` | Selective mutation decisions |
| `queued_policy.py` | Persistent exposure queue management |
| `phase2_forwarding.py` | Forwarding and VIP mapping operations |
| `live_measurements.py` | Live network performance measurements |
| `evaluation_metrics.py` | Experimental metric calculations |
| `analyze_final.py` | Statistical analysis and figure generation |
| `setup.sh` | Automated environment setup |

---

## 14. Complete Research Dataset

The complete original experimental dataset is available through GitHub Releases.

<p align="center">
  <a href="https://github.com/Zohaib-Shah-002/Adaptive-Moving-Target-Defense-in-Software-Defined-Networks/releases/tag/v1.0.0">
    <img src="https://img.shields.io/badge/Download-Complete_Research_Package-blue?style=for-the-badge&logo=github">
  </a>
</p>

### Release Information

| Component | Value |
|---|---:|
| Release version | v1.0.0 |
| Compressed package | 112.34 MiB |
| Extracted project | Approximately 835 MiB |
| Original experimental results | Approximately 806 MiB |
| Total archived files | 189,334 |
| Checksum-verified files | 189,333 |
| Missing files | 0 |
| Checksum mismatches | 0 |

### Download

[Download MTD_SDN_Final.zip](https://github.com/Zohaib-Shah-002/Adaptive-Moving-Target-Defense-in-Software-Defined-Networks/releases/download/v1.0.0/MTD_SDN_Final.zip)

Repository access is required while the project remains private.

### Package Contents

The complete package includes:

- Original Phase 1 experimental measurements.
- Original Phase 2 experimental measurements.
- Detector evaluation records.
- Experimental metadata and configurations.
- Raw logs and processed numerical results.
- Research figures and tables.
- Complete source code.
- Analysis and figure-generation scripts.
- Installation dependencies.
- SHA-256 integrity manifest.
- Reproducibility instructions.

The GitHub source repository provides convenient access to the implementation and selected research evidence.

The release package contains the complete original experimental data.

---

## 15. Software Requirements

The project was developed and evaluated on Ubuntu Linux.

| Software | Version |
|---|---|
| Ubuntu | 24.04 LTS |
| Mininet | 2.3.0 |
| Open vSwitch | 3.3.9 |
| Ryu | 4.34 |
| OpenFlow | 1.3 |
| Controller Python | 3.10.22 |
| System Python | 3.12.3 |
| Eventlet | 0.33.3 |
| Nmap | 7.94 |
| iPerf3 | 3.16 |
| Git | 2.43.0 |

Additional Python dependencies are recorded in:

- [Controller Requirements](environment/requirements-controller.txt)
- [Analysis Requirements](environment/requirements-analysis.txt)
- [System Packages](environment/system_packages.txt)
- [Software Versions](environment/software_versions.txt)

A Ryu compatibility patch is included.

---

## 16. Installation

### Step 1: Clone the Repository

```bash
git clone https://github.com/Zohaib-Shah-002/Adaptive-Moving-Target-Defense-in-Software-Defined-Networks.git

cd Adaptive-Moving-Target-Defense-in-Software-Defined-Networks
```

### Step 2: Install uv

Install the uv Python environment manager using its official instructions:

https://docs.astral.sh/uv/getting-started/installation/

Verify installation:

```bash
uv --version
```

### Step 3: Install the Project Environment

```bash
bash environment/setup.sh
```

The installation script is designed to:

1. Install required Ubuntu system packages.
2. Create the Python 3.10 controller environment.
3. Install Ryu and its dependencies.
4. Apply the Ryu compatibility patch.
5. Create the Python analysis environment.
6. Install numerical analysis and visualization libraries.
7. Perform implementation dependency checks.

The script expects a fresh project directory without existing project virtual environments.

The automated installer has passed syntax validation. Full installation on a separate machine remains unverified.

---

## 17. Running the Project

All commands should be executed from the project root unless otherwise stated.

### 17.1 Check Baseline Dependencies

```bash
/usr/bin/python3 -B scripts/mtd/periodic_mtd/run_phase1.py --check
```

### 17.2 Check Adaptive MTD Dependencies

```bash
/usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --check
```

These checks do not start live network experiments.

### 17.3 Run Automated Tests

```bash
cd scripts/mtd/adaptive_mtd

../../../.venv-analysis/bin/python -B \
  -m unittest discover -s . -p 'test_*.py'

cd ../../..
```

The verified implementation passed 213 automated unit tests.

### 17.4 Run a Short Baseline Validation

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/periodic_mtd/run_phase1.py --smoke
```

This performs a short static and periodic MTD experiment.

Expected execution time: approximately 1–3 minutes.

### 17.5 Run a Short Adaptive Validation

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/adaptive_mtd/run_final.py --validate
```

This performs two 115-second validation trials.

Expected execution time: approximately 4–6 minutes.

These validation experiments confirm functionality. They do not replace the original formal experimental campaigns.

---

## 18. Reproducing the Experiments

### 18.1 Phase 1 — Complete Baseline Campaign

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/periodic_mtd/run_phase1.py \
  --duration 180 \
  --repeats 3 \
  --seed 20261102
```

This command executes:

- Static networking.
- Periodic MTD at 10 seconds.
- Periodic MTD at 30 seconds.
- Periodic MTD at 60 seconds.

Total: 12 trials.

Expected execution time: approximately 36–40 minutes.

### 18.2 Phase 2 — Inspect Experimental Plan

```bash
/usr/bin/python3 -B \
  scripts/mtd/adaptive_mtd/run_final.py \
  --plan \
  --profiles fast,paced \
  --repeats 3 \
  --seed 20261104 \
  --detector-profile multiscale_v1 \
  --threshold 12 \
  --window 2 \
  --slow-window 30 \
  --slow-threshold 20 \
  --port-window 10 \
  --port-threshold 20 \
  --reuse-delays 5,10,20,30
```

The planning command displays the experimental configuration without starting the network.

### 18.3 Phase 2 — Complete Adaptive MTD Campaign

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/adaptive_mtd/run_final.py \
  --campaign \
  --profiles fast,paced \
  --repeats 3 \
  --seed 20261104 \
  --detector-profile multiscale_v1 \
  --threshold 12 \
  --window 2 \
  --slow-window 30 \
  --slow-threshold 20 \
  --port-window 10 \
  --port-threshold 20 \
  --reuse-delays 5,10,20,30
```

Total: 48 formal trials.

Expected execution time: approximately 145–155 minutes.

### 18.4 Detector Evaluation

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/adaptive_mtd/run_final.py \
  --detector \
  --detector-profile both \
  --repeats 3 \
  --seed 20261104 \
  --threshold 12 \
  --window 2 \
  --slow-window 30 \
  --slow-threshold 20 \
  --port-window 10 \
  --port-threshold 20
```

Total: 30 detector evaluation episodes.

Expected execution time: approximately 13–15 minutes.

### 18.5 View Available Commands

```bash
python3 scripts/mtd/periodic_mtd/run_phase1.py --help

python3 scripts/mtd/adaptive_mtd/run_final.py --help
```

### Generated Results

New experimental sessions are saved separately under the experiment runners' configured output directories.

The original datasets should remain unchanged.

---

## 19. Reproducing Figures and Tables

Researchers do not need to repeat the complete experiments to regenerate the existing numerical results.

The original measurements are available in the complete release package.

### Step 1: Download the Research Package

Download `MTD_SDN_Final.zip` from:

[Complete Research Package — v1.0.0](https://github.com/Zohaib-Shah-002/Adaptive-Moving-Target-Defense-in-Software-Defined-Networks/releases/tag/v1.0.0)

### Step 2: Extract the Package

```bash
unzip MTD_SDN_Final.zip

cd MTD_SDN_Final
```

### Step 3: Verify Dataset Integrity

```bash
sha256sum --quiet -c SHA256SUMS.txt
```

An exit status of zero indicates that the listed files match their recorded checksums.

### Step 4: Install the Environment

```bash
bash environment/setup.sh
```

### Step 5: Reproduce Phase 1 Figures

```bash
.venv-analysis/bin/python \
  "results/Phase_1_Final/phase 1 exp figures/scripts/build_phase1_figures.py" \
  --source results/Phase_1_Final/data/formal_12run \
  --out reproduced_baseline
```

### Step 6: Reproduce Phase 2 Figures

Create separate working copies of the original datasets:

```bash
mkdir -p reproduced_adaptive

cp -a results/Phase_2_Final/data/main_48_trials \
  reproduced_adaptive/

cp -a results/Phase_2_Final/data/detector_30_episodes \
  reproduced_adaptive/
```

Run the analysis:

```bash
.venv-analysis/bin/python \
  scripts/mtd/adaptive_mtd/analyze_final.py \
  reproduced_adaptive/main_48_trials
```

```bash
.venv-analysis/bin/python \
  scripts/mtd/adaptive_mtd/analyze_final.py \
  reproduced_adaptive/detector_30_episodes
```

### Step 7: Reproduce Phase 2 Tables

```bash
mkdir -p \
  reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas

cp -a \
  results/Phase_2_Final/Report_Ready_Evidence/08_Methodology_Formulas/Verified_Source_Data \
  reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas/

cp \
  results/Phase_2_Final/Report_Ready_Evidence/08_Methodology_Formulas/build_phase2_tables.py \
  reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas/
```

```bash
.venv-analysis/bin/python \
  reproduced_tables/Report_Ready_Evidence/08_Methodology_Formulas/build_phase2_tables.py
```

These instructions require the complete release package, not only the lightweight GitHub source repository.

For additional details, refer to the [Reproducibility Guide](docs/REPRODUCIBILITY.md).

---

## 20. Reproducibility Verification

The project underwent extensive verification before packaging.

| Verification | Result |
|---|---|
| Phase 1 original experimental files | 46,870 verified |
| Phase 2 original experimental files | 141,992 verified |
| Combined original experimental files | 188,862 verified |
| Automated unit tests | 213 passed |
| Phase 1 numerical reproduction | Passed |
| Phase 2 statistical reproduction | Passed |
| Seven adaptive research tables | Reproduced identically |
| Periodic MTD live validation | Passed |
| Adaptive MTD live validation | Passed |
| Final archive integrity | Passed |
| Archive checksum mismatches | 0 |
| Archive missing files | 0 |
| Archive duplicate entries | 0 |
| Archive extraction | Passed |

### Statistical Reproducibility

The original and regenerated Phase 2 statistical CSV files were identical.

All seven final Phase 2 research tables were also reproduced identically.

Regenerated Phase 2 image files were not binary-identical to the original images, although the underlying numerical results matched.

### Independent Local Execution

Both periodic and adaptive implementations successfully executed from the cleaned project directory using recreated local software environments.

---

## 21. Experimental Scope and Limitations

The following considerations are important when interpreting the results:

- The evaluation is performed in an isolated Mininet environment.
- The threat model considers an internal network scanning host without access to current controller mappings.
- Legitimate clients use current VIP mappings.
- Mapping-distribution delay is excluded from the baseline measurements.
- Host discovery concerns the protected virtual IP pool, not concealment of every physical host.
- Active measurement probes may contribute to detector activity.
- Detector thresholds are fixed during the formal evaluation.
- The mutation budget applies to scan-triggered host changes.
- Maximum-age fallback mutations are not charged to this budget.
- New live measurements may vary with hardware, operating system, scheduling, and network timing.
- The complete automated installer has not yet been validated on a separate computer.
- Preliminary experiments and supplementary pilots are excluded from the final primary research package.

### Responsible Use

This implementation is intended for academic research, network security education, and authorized experimentation.

Execute network reconnaissance and defense experiments only within an isolated and authorized test environment.

Avoid global Mininet cleanup commands when other network experiments are active.

---

## 22. Project Status

| Component | Status |
|---|---|
| Static network implementation | Completed |
| Periodic MTD implementation | Completed |
| Adaptive MTD implementation | Completed |
| Multiscale scan detector | Completed |
| Selective mutation policy | Completed |
| Persistent exposure queue | Completed |
| Mutation-budget management | Completed |
| Phase 1 experimental evaluation | Completed |
| Phase 2 experimental evaluation | Completed |
| Detector evaluation | Completed |
| Statistical analysis | Completed |
| Research figures and tables | Completed |
| Source code verification | Completed |
| Dataset integrity verification | Completed |
| Reproducibility package | Available |
| Research report | In preparation |

---

## Research Package and Documentation

- [Complete Research Package](https://github.com/Zohaib-Shah-002/Adaptive-Moving-Target-Defense-in-Software-Defined-Networks/releases/tag/v1.0.0)
- [Implementation Scripts](scripts/mtd)
- [Phase 1 Experimental Results](results/Phase_1)
- [Phase 2 Experimental Results](results/Phase_2)
- [Installation Environment](environment)
- [Reproducibility Guide](docs/REPRODUCIBILITY.md)

---

## Conclusion

This project investigates the security and performance trade-off of Moving Target Defense in Software-Defined Networks.

The baseline evaluation examines how fixed mutation intervals affect security effectiveness and resource consumption.

The proposed adaptive mechanism extends periodic MTD by integrating multiscale scan detection, selective virtual IP mutation, persistent exposure queues, and mutation-budget constraints.

The complete implementation, original experimental datasets, numerical results, research figures, and reproducibility instructions are provided to support transparent and repeatable experimental research.

---

<p align="center">
  <strong>Adaptive Moving Target Defense in Software-Defined Networks</strong>
</p>

<p align="center">
  Network Security | Software-Defined Networking | Moving Target Defense | Experimental Research
</p>
