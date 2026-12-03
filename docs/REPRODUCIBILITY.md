
# Adaptive Moving Target Defense in Software-Defined Networks

<p align="center">
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/Ubuntu-24.04-E95420?style=for-the-badge&logo=ubuntu&logoColor=white">
  <img src="https://img.shields.io/badge/Mininet-2.3.0-blue?style=for-the-badge">
  <img src="https://img.shields.io/badge/Ryu-4.34-green?style=for-the-badge">
  <img src="https://img.shields.io/badge/OpenFlow-1.3-orange?style=for-the-badge">
</p>

## 1. Project Overview

This project presents an adaptive Moving Target Defense (MTD) framework for Software-Defined Networks (SDN) to improve network security against reconnaissance while maintaining network performance and controlling resource consumption.

Moving Target Defense dynamically changes the virtual IP addresses (VIPs) of protected hosts, making previously collected network information less useful to attackers.

The project consists of two main stages:

- **Phase 1:** Implementation and comparative evaluation of static networking and periodic Moving Target Defense.
- **Phase 2:** Development of an adaptive MTD mechanism using multiscale scan detection, selective IP mutation, mutation-budget constraints, and persistent exposure queues.

The framework is implemented using Python, Mininet, Open vSwitch, Ryu, and OpenFlow.

---

## 2. Research Motivation

Traditional networks use relatively static IP addresses, allowing attackers to discover network resources and reuse previously collected information.

Periodic Moving Target Defense addresses this problem by changing virtual IP addresses at fixed intervals. However, frequent mutation introduces additional controller processing and forwarding-rule updates, while infrequent mutation increases the lifetime of exposed network information.

The main objective of this project is to investigate how adaptive IP mutation can balance security effectiveness, network performance, and resource consumption.

### Research Objectives

- Reduce the usefulness of previously discovered network addresses.
- Investigate the impact of different mutation intervals.
- Detect different network scanning behaviors.
- Selectively mutate exposed protected hosts.
- Control unnecessary mutation and controller overhead.
- Maintain legitimate network communication.

---

## 3. Related Work

The initial implementation was motivated by existing research on IP address mutation in Software-Defined Networks.

**Reference paper:**

[Moving Target Defense Research — Engineering, Technology & Applied Science Research](https://etasr.com/index.php/ETASR/article/view/4316/2562)

The project extends the investigation of periodic MTD by evaluating multiple mutation intervals and introducing an adaptive mechanism that considers network scanning behavior, host exposure, and resource constraints.

---

## 4. Main Contributions

| Contribution | Description |
|---|---|
| Periodic MTD | Comparative evaluation of fixed mutation intervals |
| Multiscale Scan Detection | Detection of fast, slow, and vertical scanning behaviors |
| Selective IP Mutation | Mutation of relevant exposed hosts instead of unnecessary network-wide changes |
| Mutation Budget | Control of scan-triggered mutation frequency |
| Persistent Exposure Queue | Retention of deferred mutation requests |
| Maximum-Age Fallback | Time-based mutation to limit prolonged address exposure |
| Experimental Evaluation | Comparative security, network performance, and resource-consumption analysis |

---

## 5. System Architecture

The proposed framework integrates network monitoring, scan detection, exposure tracking, adaptive mutation decisions, and OpenFlow-based forwarding.

```mermaid
flowchart TD
    A[Network Traffic] --> B[OpenFlow Switches]
    B --> C[Ryu SDN Controller]
    C --> D[Multiscale Scan Detection]
    D --> E[Host Exposure Tracking]
    E --> F[Persistent Exposure Queue]
    F --> G[Adaptive Mutation Policy]
    H[Budget and Cooldown Constraints] --> G
    I[Maximum-Age Fallback] --> G
    G --> J[Virtual IP Mutation]
    J --> K[OpenFlow Rule Updates]
    K --> B
```

### Architecture Components

| Component | Function |
|---|---|
| SDN Controller | Centralized network management |
| OpenFlow Switches | Packet forwarding and rule execution |
| Scan Detector | Identification of suspicious scanning activity |
| Exposure Queue | Management of pending host mutations |
| Mutation Policy | Selection of eligible protected hosts |
| VIP Manager | Management of virtual IP mappings |
| Measurement System | Collection of security and performance metrics |

---

## 6. Network Environment

The experimental testbed consists of three OpenFlow switches and eight hosts managed by a centralized Ryu controller.

| Parameter | Configuration |
|---|---|
| Network Emulator | Mininet |
| SDN Controller | Ryu |
| Virtual Switches | Open vSwitch |
| Control Protocol | OpenFlow 1.3 |
| Number of Switches | 3 |
| Number of Hosts | 8 |
| Protected Servers | h3, h4, h8 |
| HTTP Client | h1 |
| TCP Client | h2 |
| Scanning Host | h5 |
| ICMP Client | h6 |
| Virtual IP Pool | 10.0.0.100–10.0.0.199 |
| Candidate Virtual Addresses | 100 |

### Threat Model

The attacker is represented by an internal scanning host that can communicate with the public virtual IP pool but does not have access to the controller's current IP mappings.

Legitimate clients communicate with protected services using current virtual IP mappings.

The evaluation focuses on network reconnaissance, service discovery, and delayed reuse of previously discovered endpoints.

---

## 7. Phase 1 — Static and Periodic Moving Target Defense

The first phase investigates the relationship between mutation frequency, security effectiveness, and network performance.

### Compared Configurations

| Configuration | Mutation Interval |
|---|---:|
| Static Network | No mutation |
| Periodic MTD | 10 seconds |
| Periodic MTD | 30 seconds |
| Periodic MTD | 60 seconds |

Each configuration is evaluated three times under concurrent network traffic and reconnaissance activity.

### Experimental Settings

| Parameter | Value |
|---|---:|
| Total Trials | 12 |
| Repetitions | 3 |
| Trial Duration | 180 seconds |
| Random Seed | 20261102 |
| Network Scan Interval | 23 seconds |
| TCP Measurement Interval | 17 seconds |

The baseline evaluation provides the foundation for developing the proposed adaptive mechanism.

---

## 8. Phase 2 — Proposed Adaptive Moving Target Defense

The proposed mechanism dynamically responds to suspicious network activity instead of relying exclusively on fixed mutation intervals.

### 8.1 Multiscale Scan Detection

The detector uses multiple observation windows to identify different scanning behaviors.

| Detection Type | Window | Threshold |
|---|---:|---:|
| Fast Horizontal Scanning | 2 seconds | 12 destinations |
| Slow Horizontal Scanning | 30 seconds | 20 destinations |
| Vertical Port Scanning | 10 seconds | 20 ports |

### 8.2 Selective Virtual IP Mutation

When suspicious activity is detected, the controller evaluates the exposure information and prioritizes relevant protected hosts for mutation.

This avoids unnecessary mutation of all protected hosts whenever a scan is detected.

### 8.3 Mutation-Budget Management

The proposed policy controls scan-triggered host mutations using budget and cooldown constraints.

| Parameter | Value |
|---|---:|
| Mutation Budget | 3 host changes |
| Budget Window | 30 seconds |
| Mutation Cooldown | 5 seconds |
| Maximum-Age Fallback | 60 seconds |
| Queue Response Target | 30 seconds |

The mutation budget applies to scan-triggered host changes. Maximum-age fallback mutations are managed separately.

### 8.4 Persistent Exposure Queue

When a host cannot be mutated immediately because of budget or cooldown constraints, its exposure information is retained in a persistent queue.

The controller can reconsider pending requests when mutation resources become available.

### 8.5 Adaptive Decision Process

```mermaid
flowchart TD
    A[Monitor Network Activity] --> B{Suspicious Scan?}
    B -- Yes --> C[Identify Exposed Hosts]
    C --> D[Update Exposure Queue]
    D --> E{Budget and Cooldown Available?}
    E -- Yes --> F[Select Eligible Hosts]
    E -- No --> G[Retain Pending Requests]
    G --> A
    B -- No --> H[Check Maximum-Age Fallback]
    H --> I{Fallback Required?}
    I -- Yes --> F
    I -- No --> A
    F --> J[Mutate Virtual IP Addresses]
    J --> K[Update OpenFlow Rules]
    K --> A
```

---

## 9. Experimental Methodology

The experimental evaluation considers static, periodic, adaptive all-host, selective, budget-constrained, and queue-based mutation strategies.

### Experimental Design

| Parameter | Phase 1 | Phase 2 |
|---|---:|---:|
| Configurations | 4 | 8 |
| Scan Profiles | 1 | 2 |
| Repetitions | 3 | 3 |
| Trial Duration | 180 s | 180 s |
| Total Trials | 12 | 48 |
| Random Seed | 20261102 | 20261104 |

An additional 30 labelled detector evaluation episodes compare the legacy and multiscale detection mechanisms.

### Performance Metrics

| Category | Evaluated Metrics |
|---|---|
| Security | Host discovery, service discovery, delayed endpoint reuse |
| Network Performance | HTTP availability, latency, TCP throughput, TCP completion, ICMP packet loss |
| Controller Overhead | CPU utilization, memory consumption, managed FlowMods |
| Mutation Performance | Mutation count, mutation duration, deferred exposure |
| Detection Performance | Detection outcomes under labelled scanning scenarios |

The experiments use controlled network traffic and seeded schedules to support consistent comparisons between defense policies.

---

## 10. Experimental Results

### 10.1 Phase 1 — Security Performance

<p align="center">
  <img src="results/Phase_1/figures/01_delayed_reachability.png" width="48%">
  <img src="results/Phase_1/figures/02_service_discovery.png" width="48%">
</p>

<p align="center">
  <em>Delayed endpoint reachability and service discovery under different mutation intervals.</em>
</p>

### 10.2 Phase 1 — Network Performance

<p align="center">
  <img src="results/Phase_1/figures/03_http_availability.png" width="48%">
  <img src="results/Phase_1/figures/11_tcp_throughput.png" width="48%">
</p>

<p align="center">
  <em>HTTP availability and TCP throughput under static and periodic MTD.</em>
</p>

### 10.3 Phase 1 — Controller Overhead

<p align="center">
  <img src="results/Phase_1/figures/07_controller_cpu.png" width="48%">
  <img src="results/Phase_1/figures/08_openflow_updates.png" width="48%">
</p>

<p align="center">
  <em>Controller processing and OpenFlow update overhead.</em>
</p>

[View all Phase 1 results](results/Phase_1)

---

### 10.4 Phase 2 — Delayed Endpoint Reuse

<p align="center">
  <img src="results/Phase_2/02_Delayed_Endpoint_Reuse/fast_delayed_reuse.png" width="48%">
  <img src="results/Phase_2/02_Delayed_Endpoint_Reuse/paced_delayed_reuse.png" width="48%">
</p>

<p align="center">
  <em>Delayed endpoint reuse under fast and paced scanning behaviors.</em>
</p>

### 10.5 Phase 2 — HTTP Availability

<p align="center">
  <img src="results/Phase_2/03_HTTP_Availability_Latency/fast_http_availability_percent.png" width="48%">
  <img src="results/Phase_2/03_HTTP_Availability_Latency/paced_http_availability_percent.png" width="48%">
</p>

<p align="center">
  <em>Legitimate service availability across different defense policies.</em>
</p>

### 10.6 Phase 2 — Controller Overhead

<p align="center">
  <img src="results/Phase_2/05_Controller_Overhead/fast_managed_flowmods_sent.png" width="48%">
  <img src="results/Phase_2/05_Controller_Overhead/paced_managed_flowmods_sent.png" width="48%">
</p>

<p align="center">
  <em>Managed OpenFlow updates under fast and paced scanning profiles.</em>
</p>

### 10.7 Detector Performance

<p align="center">
  <img src="results/Phase_2/07_Detector_Performance/detector_episode_outcomes.png" width="75%">
</p>

<p align="center">
  <em>Comparative evaluation of legacy and multiscale scan detection.</em>
</p>

### Complete Experimental Results

| Evaluation | Results |
|---|---|
| Host Discovery | [View Results](results/Phase_2/01_Host_Discovery) |
| Delayed Endpoint Reuse | [View Results](results/Phase_2/02_Delayed_Endpoint_Reuse) |
| HTTP Availability and Latency | [View Results](results/Phase_2/03_HTTP_Availability_Latency) |
| TCP and ICMP Performance | [View Results](results/Phase_2/04_TCP_ICMP_Performance) |
| Controller Overhead | [View Results](results/Phase_2/05_Controller_Overhead) |
| Mutation Queue | [View Results](results/Phase_2/06_Mutation_Queue) |
| Detector Performance | [View Results](results/Phase_2/07_Detector_Performance) |

---

## 11. Repository Structure

```text
.
├── README.md
│
├── scripts/
│   └── mtd/
│       ├── periodic_mtd/
│       └── adaptive_mtd/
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

### Main Implementation Files

| File | Description |
|---|---|
| `run_phase1.py` | Static and periodic MTD experiment runner |
| `phase1_controller.py` | Baseline SDN controller |
| `run_final.py` | Adaptive MTD experiment runner |
| `final_controller.py` | Proposed adaptive SDN controller |
| `multiscale_detector.py` | Multiscale scan detection |
| `multiscale_policy.py` | Detection and mutation policy integration |
| `multiscale_queue.py` | Queue-based adaptive response |
| `selective_policy.py` | Selective mutation decisions |
| `queued_policy.py` | Persistent exposure management |
| `phase2_forwarding.py` | VIP mapping and packet forwarding |
| `live_measurements.py` | Network performance measurements |
| `analyze_results.py` | Baseline result analysis |
| `analyze_final.py` | Adaptive MTD result analysis |

---

## 12. Software Requirements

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

All required Python dependencies and system package information are available in the [environment directory](environment).

---

## 13. Installation

### Clone the Repository

```bash
git clone https://github.com/Zohaib-Shah-002/Adaptive-Moving-Target-Defense-in-Software-Defined-Networks.git

cd Adaptive-Moving-Target-Defense-in-Software-Defined-Networks
```

### Install the Python Environment Manager

Install `uv` using the official installation instructions:

https://docs.astral.sh/uv/getting-started/installation/

### Install Project Dependencies

```bash
bash environment/setup.sh
```

The setup script installs the required system packages, creates the controller and analysis environments, and applies the Ryu compatibility patch.

The installer expects a fresh project directory and has not been tested on a separate computer.

---

## 14. Running the Project

Execute the following commands from the project root directory.

### Check Dependencies

```bash
/usr/bin/python3 -B scripts/mtd/periodic_mtd/run_phase1.py --check

/usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --check
```

### Run a Short Periodic MTD Experiment

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/periodic_mtd/run_phase1.py --smoke
```

### Run a Short Adaptive MTD Experiment

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/adaptive_mtd/run_final.py --validate
```

### Run the Complete Phase 1 Evaluation

```bash
sudo /usr/bin/python3 -B \
  scripts/mtd/periodic_mtd/run_phase1.py \
  --duration 180 \
  --repeats 3 \
  --seed 20261102
```

### Run the Complete Phase 2 Evaluation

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

### Run Detector Evaluation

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

### Estimated Execution Times

| Experiment | Approximate Duration |
|---|---:|
| Periodic MTD Validation | 1–3 minutes |
| Adaptive MTD Validation | 4–6 minutes |
| Complete Phase 1 Evaluation | 36–40 minutes |
| Complete Phase 2 Evaluation | 145–155 minutes |
| Detector Evaluation | 13–15 minutes |

New experimental measurements are stored in separate session directories under `results/`.

Experiments should be conducted only in an authorized and isolated Mininet environment.

---

## 15. Documentation

- [Implementation Scripts](scripts/mtd)
- [Phase 1 Results](results/Phase_1)
- [Phase 2 Results](results/Phase_2)
- [Installation Requirements](environment)
- [Detailed Experimental Instructions](docs/REPRODUCIBILITY.md)

---

## Conclusion

This project investigates the security and performance trade-off of Moving Target Defense in Software-Defined Networks.

The proposed adaptive mechanism combines multiscale scan detection, selective virtual IP mutation, persistent exposure queues, and mutation-budget management to address the limitations of fixed-interval mutation.

The experimental framework provides a comprehensive platform for studying adaptive network defense, security effectiveness, legitimate network performance, and SDN controller resource consumption.

---

<p align="center">
  <strong>Software-Defined Networking | Moving Target Defense | Network Security</strong>
</p>
