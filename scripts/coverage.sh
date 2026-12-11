#!/bin/sh
# Measures Veyl's signatures against CrowdSec's virtual patches: one synthetic request per rule,
# run through the real detector as an unserved request. Prints every gap. Needs git, python, PyYAML.
# Usage: sh scripts/coverage.sh
set -e
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/crowdsecurity/hub.git "$tmp/hub"
git -C "$tmp/hub" sparse-checkout set appsec-rules/crowdsecurity
python -E -P scripts/coverage_reqs.py "$tmp/hub/appsec-rules/crowdsecurity" "$tmp/reqs.json"
cd engine
VEYL_COVERAGE="$tmp/reqs.json" go test -count=1 -run TestCoverage -v ./internal/sigs/ | grep -E '^(GAP|coverage)'
