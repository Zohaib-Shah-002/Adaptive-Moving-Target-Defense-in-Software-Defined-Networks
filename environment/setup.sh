#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "========== SYSTEM DEPENDENCIES =========="

if ! command -v uv >/dev/null 2>&1; then
    echo "STOP: Install uv first: https://docs.astral.sh/uv/"
    exit 1
fi

if [[ -e .venv-ryu310 || -e .venv-analysis ]]; then
    echo "STOP: Existing environments detected."
    echo "Use a fresh project extraction for installation."
    exit 1
fi

sudo apt-get update

sudo apt-get install -y \
    mininet openvswitch-switch openvswitch-common \
    nmap iperf3 curl iputils-ping tcpdump iproute2 \
    python3 python3-numpy python3-matplotlib patch

echo "========== CONTROLLER ENVIRONMENT =========="

uv venv --python 3.10.22 --seed .venv-ryu310

.venv-ryu310/bin/python -m pip install \
    pip==23.3.2 setuptools==58.2.0 wheel==0.48.0

.venv-ryu310/bin/python -m pip install \
    --no-build-isolation \
    -r environment/requirements-controller.txt

echo "========== COMPATIBILITY PATCH =========="

patch -d .venv-ryu310/lib/python3.10/site-packages \
    -p0 < environment/patches/ryu_eventlet.patch

.venv-ryu310/bin/ryu-manager --version

echo "========== ANALYSIS ENVIRONMENT =========="

uv venv --python /usr/bin/python3 --seed .venv-analysis

.venv-analysis/bin/python -m pip install \
    -r environment/requirements-analysis.txt

.venv-analysis/bin/python -c \
    "import numpy, pandas, matplotlib; print('PASS: Analysis environment')"

echo "========== IMPLEMENTATION CHECKS =========="

/usr/bin/python3 -B scripts/mtd/periodic_mtd/run_phase1.py --check

/usr/bin/python3 -B scripts/mtd/adaptive_mtd/run_final.py --check

echo "========== INSTALLATION COMPLETE =========="
