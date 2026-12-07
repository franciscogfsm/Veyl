# Detector comparison

Replays the reality suite's Log Drain traffic through other open-source detectors and compares
them with Veyl on the same requests. It is a separate Go module, so the engine gains no
dependencies.

```sh
cd engine
VEYL_REALITY_DUMP=/tmp/dump VEYL_REALITY_SEEDS=10 go test ./internal/detect -run TestReality -count=1
cd tools/compare
sh fetch.sh /tmp/rules
go run . /tmp/dump /tmp/rules > results.md
```

| Detector | How it runs here |
|---|---|
| Veyl | Its verdicts from the reality suite. A request counts as stopped when Veyl's secrets guard denied it, or when it came after Veyl recommended blocking its source. |
| OWASP CRS v4, paranoia 1 and 2 | The real rules in the real engine (Coraza). It sees the method, URL, Host and User-Agent, the same fields the drain carries. It blocks per request and never bans a source. |
| CrowdSec | Its real scenario files and data files: the base HTTP collection and the HTTP CVE collection, as `fetch.sh` downloads them. The filters run through expr, the expression engine CrowdSec uses. The parsers (nginx and http-logs) and the leaky buckets are re-implemented here. A bucket overflow bans the source. |
| Fail2ban | The `nginx-botsearch` and `apache-badbots` filters with the `jail.conf` defaults (5 in 10 minutes, and 1 for bad bots). |

CrowdSec and Fail2ban read logs, so on Vercel they would read the same Log Drain Veyl does. Their
bans take effect from the drain batch after the request that tripped them (5 s batches), the same
delivery delay Veyl's verdicts get in the reality suite. CRS is left inline, which is the most
favourable case for it: on Vercel it needs a proxy in front of the site.

What this does not measure:

- **CrowdSec's community blocklist and Cloudflare/Vercel reputation.** These block known-bad IPs no matter what they send. The harness uses random addresses, so they can't help or hurt here.
- **Real traffic.** Every visitor and attacker in the dump is a model written for the reality suite, so the comparison is only as good as those models.
- **Anything inline.** CRS sees each request before the site answers. Veyl and the log-based tools act after the drain delivers it, which is why CRS stops fast tools on their first request.
