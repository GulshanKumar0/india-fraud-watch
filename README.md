# India Fraud Watch · v1.0.0

A local, defensive banking impersonation intelligence prototype for Indian banks and payment services. Created for Gulshan Kumar.

**Download:** [Windows releases](https://github.com/GulshanKumar0/india-fraud-watch/releases). The Windows executable is provided only after the build and tests pass.

## Quick start

1. Download `IndiaFraudWatch.exe` from the latest release (Windows x64). Compare its SHA-256 with `SHA256SUMS.txt`. The prototype is unsigned; confirm the file's source before using it.
2. Run it. A local dashboard opens on 127.0.0.1 (port 8766, or a free port if occupied). Keep the app running during monitoring.
3. Expand **Sources & API settings**. Review the brand terms and official-domain exclusions. Enable only providers that you are authorized to use. Add keys for PhishTank, URLhaus, VirusTotal and Safe Browsing if you have permitted access.
4. Click **Scan once** or **Start monitoring**. No manual candidate URLs are necessary. Source health shows pending, configured, connected, partial, failed or missing-key status.
5. Examine defanged candidates, evidence and risk scores. Mark review status; export a CSV. **Stop** interrupts a scan. **Exit application** terminates the local service.

## Data sources

| Provider | Role | Credentials |
|---|---|---|
| [OpenPhish](https://openphish.com/phishing_feeds.html) | Phishing URL discovery | No key for community feed; terms apply |
| [PhishTank](https://phishtank.org/developer_info.php) | Verified phishing feed | Application key |
| [crt.sh](https://crt.sh/) | Passive certificate search for brand terms | No key; best effort |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Malware distribution URLs | Auth-Key |
| [RDAP](https://rdap.org/) | Domain registration data | Public lookup; may fail for subdomains |
| [Google DNS](https://developers.google.com/speed/public-dns/docs/doh/json) | DNS resolution metadata | No key |
| [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api) | Existing URL report, never submits for scan | API key; usage restrictions |
| [Safe Browsing](https://developers.google.com/safe-browsing/v4/) | Threat list check | API key; eligible non-commercial use |

The application never fetches candidate website contents. It fetches only provider feeds and (if enabled) passive provider lookups. External verification is opt-in because it shares indicators with providers. Provider access terms and current quotas apply; free access is not necessarily authorized for organizational or government deployments. API keys are stored in the local profile in plain text in V1; do not use sensitive institutional credentials without approval. No keys or findings are included in this repository.

## Scope and limitations

V1 has 15 default editable brands, automatic collection, basic term-based India relevance filtering, recent-certificate lookup, evidence scoring, review status, CSV export, source health, scan controls and local persistence. Risk scores are heuristic, not probabilities or proof of crime. The default allowlist is illustrative; verify official domains before deployment. Some phishing URLs will be missed, particularly unrelated hostnames, compromised legitimate sites and novel misspellings. Certificate dates are not domain registration dates. CT queries are best-effort and limited to one term per brand per cycle. DNS resolution is not a safety verdict. No live provider integration has been demonstrated in the build environment.

## Build from source

Go 1.22 or later; no third-party dependencies.

```sh
go test ./...
go run .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o IndiaFraudWatch.exe .
```

On Windows, `go build -o IndiaFraudWatch.exe .` builds natively. The source is organized into passive source adapters, classification, evidence storage, verification and a browser dashboard. V1 uses local JSON persistence rather than SQLite to eliminate dependencies for the cross-platform build. Upgrades will migrate to a versioned database as required.

All rights reserved to Gulshan Kumar.
