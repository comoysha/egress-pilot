#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

export PYTHONPATH=src
python3 -m unittest discover -s tests -v
python3 -m egress_pilot compile --config examples/compiler.example.yaml --dry-run
python3 -m egress_pilot demo --once
