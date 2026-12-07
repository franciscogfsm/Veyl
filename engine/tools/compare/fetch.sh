#!/bin/sh
# Downloads the CrowdSec and Fail2ban rule files the comparison runs (not vendored: they keep
# their own licenses, and fresh copies keep the comparison honest).
#
#	sh fetch.sh [rules dir]     (default ./rules)
set -eu
out=${1:-rules}
hub=https://raw.githubusercontent.com/crowdsecurity/hub/master
data=https://hub-data.crowdsec.net/web
f2b=https://raw.githubusercontent.com/fail2ban/fail2ban/master/config/filter.d
mkdir -p "$out/crowdsec/cve" "$out/crowdsec/data" "$out/fail2ban"

get() { curl -sfL -o "$2" "$1" || { echo "failed: $1" >&2; exit 1; }; }

# CrowdSec's base HTTP collection, its CVE collection, and the data files their scenarios read.
for col in base-http-scenarios http-cve; do
	get "$hub/collections/crowdsecurity/$col.yaml" "$out/crowdsec/$col.collection"
done
scenarios() { awk '/^scenarios:/{on=1; next} /^[a-z]/{on=0} on && /^  - /{print $2}' "$1"; }
scenarios "$out/crowdsec/base-http-scenarios.collection" | while read -r s; do
	get "$hub/scenarios/$s.yaml" "$out/crowdsec/http-$(basename "$s" | sed 's/^http-//').yaml"
done
scenarios "$out/crowdsec/http-cve.collection" | while read -r s; do
	get "$hub/scenarios/$s.yaml" "$out/crowdsec/cve/$(basename "$s").yaml"
done
grep -ho "$data/[A-Za-z0-9_.-]*" "$out"/crowdsec/*.yaml "$out"/crowdsec/cve/*.yaml | sort -u | while read -r u; do
	get "$u" "$out/crowdsec/data/$(basename "$u")"
done

for f in apache-badbots.conf botsearch-common.conf; do
	get "$f2b/$f" "$out/fail2ban/$f"
done
echo "rules in $out: $(ls "$out"/crowdsec/*.yaml "$out"/crowdsec/cve/*.yaml | wc -l) CrowdSec scenario files, $(ls "$out"/crowdsec/data | wc -l) data files"
