# India Fraud Watch · v10.1.4

## v10.1.4 changes

- URLhaus now downloads its authorized HTTPS CSV feed into a temporary local file with a 180-second request timeout and a 256 MiB response limit, then parses incrementally. Only matching unique brand candidates are retained, subject to the existing local limit. ZIP CSV exports are also supported within a 256 MiB expansion limit. Temporary files are removed after normal completion or failure.
- Source Health shows received MiB, progress when the response size is known, parsed URL rows and retained brand matches. Interrupted or failed transfers do not import incomplete data. Retry on the next eligible scan at the existing minimum five-minute interval. Other provider limits and credentials are unchanged.

## v10.1.3 changes

- Import an authorized local PhishTank online-valid.csv in Threat discovery & review, without an API key. Stop monitoring before importing; maximum 32 MB or 100,000 rows. Only valid unique URLs marked verified and online are eligible, and normal saved brand filters and official-domain exclusions apply. Manual evidence is distinguished from authenticated provider evidence and does not double-count the same PhishTank source. No file is sent to external providers during import.
- After saving Sources & API settings, Source Health and the active-source count show enabled sources only. Disabling a source retains findings and credentials. Automatic PhishTank remains key-based.

## v10.1.2 hotfix

- Download the OpenPhish Community Feed directly from its official HTTPS GitHub feed endpoint. No cross-host redirect exception or credential forwarding is introduced. Existing HTTP 302 failures are eligible for a fresh scan; the normal 12-hour feed interval remains.

## v10.1.1 hotfix

- Use the canonical HTTPS Ransomware.live `/victims/` endpoint with trailing slash; do not follow insecure HTTP redirects. A stored v10.1.0 HTTP 308 failure is eligible for one fresh scan without waiting for its old cooldown.
- URLhaus keeps its documented HTTPS feed and five-minute minimum interval, with a 90-second total download timeout and clearer interrupted-download diagnostics (the 64 MB bound remains).

## v10.1 changes

- Search observed URLs and hostnames in either normal or defanged form, group matching URL evidence by hostname, and drill down to the matching candidates. This performs no direct website requests.
- Distinguish DNS, TLS/certificate, timeout, redirect, proxy, HTTP status and invalid provider-response failures without displaying API keys or raw response bodies. Ransomware.live displays the failed month and source status in its own panel; API authentication and endpoint are unchanged.
- Local storage remains schema 10; retain the same data directory and back it up before replacing the EXE.

A local, defensive banking impersonation intelligence prototype (complete V1–V10 roadmap implementation) for Indian banks and payment services. Created for Gulshan Kumar.

**Download:** [Windows releases](https://github.com/GulshanKumar0/india-fraud-watch/releases). The Windows executable is provided only after the build and tests pass.

## Quick start

1. Download `IndiaFraudWatch.exe` from the latest release (Windows x64). Compare its SHA-256 with `SHA256SUMS.txt`. The prototype is unsigned; confirm the file's source before using it.
2. Run it. A local dashboard opens on 127.0.0.1 (port 8766, or a free port if occupied). Keep the app running during monitoring.
3. Expand **Sources & API settings**. Review the brand terms and official-domain exclusions. Enable only providers that you are authorized to use. Add keys for providers you may use. To enable historical public urlscan reports, explicitly check its source and configure an authorized key. Enable RDAP enrichment to check registration dates.
4. Click **Scan once** or **Start monitoring**. No manual candidate URLs are necessary. Source health shows pending, configured, connected, partial, failed or missing-key status.
5. Examine defanged candidates, evidence, recent registration results, archived page reports and risk scores. Mark review status; export a CSV. **Stop** interrupts a scan. **Exit application** terminates the local service.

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
| [urlscan archive](https://docs.urlscan.io/pages/search-api-reference) | Historical public scan search and optional archived screenshots, never scan submission | Authorized API key; opt-in |
| [Safe Browsing](https://developers.google.com/safe-browsing/v4/) | Threat list check | API key; eligible non-commercial use |

The application never directly visits candidate websites or submits URLs for new scans. It fetches provider feeds, optional passive provider lookups and, when enabled, historical public urlscan screenshot images. It does not fetch HTML, scripts, or files directly from candidate sites. Optional archive markup comes only from historical urlscan records. External verification is opt-in because it shares indicators with providers. Provider access terms and current quotas apply; free access is not necessarily authorized for organizational or government deployments. API keys are stored in the local profile in plain text in V1; do not use sensitive institutional credentials without approval. No keys or findings are included in this repository.

## 2 — advanced domain monitoring

- Observed domains are matched against editable brand terms, official-domain exclusions, and one-character edit/transposition similarity for longer brand terms. Only already-discovered indicators are checked; no speculative hostnames are enumerated or probed.
- CT searches cover up to two distinct terms per configured brand, recent certificate dates are recorded, and opt-in RDAP checks look for confirmed registration dates on matching host/parent records. Registration and certificate dates are separate. This is not a comprehensive newly registered domain feed; RDAP can be unavailable, and its parent-domain logic is bounded rather than a complete public suffix implementation.
- New evidence filters for observed lookalikes, recent registration, archive reports, login/payment wording and visual comparison.

## 3 — website impersonation intelligence

- Enable the **urlscan archive** connector with an authorized API key to search existing public reports. It checks brand-related page titles and records the archived observation date and UUID. Login/verification and payment wording are lexical signals, not evidence that an actual form exists. Enable archived form analysis to inspect up to ten existing public DOM snapshots per cycle as inert text (form/field counts and password, OTP and payment field hints). Raw markup, field values and actions are discarded; nothing is executed or submitted. Archive coverage is incomplete.
- Expand **Visual intelligence** and add a genuine, non-sensitive PNG/JPEG reference for a configured brand (full-page screenshot or tightly cropped logo). Only a coarse RGB fingerprint remains locally.
- For automatic checks, enable **Compare archived screenshots** in source settings. Up to ten historical screenshot comparisons are attempted per eligible archive cycle when a reference exists. Alternatively, select an existing finding and compare a local analyst-provided screenshot without sending it to anyone. No references or comparison images from local inputs are uploaded.
- Page similarity and approximate logo tile comparison are coarse, uncalibrated visual signals; they are separate from the fraud risk score. Common layouts, different viewports and cropped images can cause false positives or negatives. No OCR, trained logo detection, live browsing, form interaction or credential entry is implemented.
- State uses the same local directory. On the first V10 launch from an older version, the app creates state.pre-v10.json before replacing state.json. Preserve the directory and back up the profile before replacing the executable. Unreadable state prevents new monitoring/writes.

## 4 — public social fraud intelligence

- X recent search: use an **app-only** bearer token and eligible search entitlement; search up to four fraud phrases per batch, last seven days according to provider coverage. Require explicit unprotected author metadata. No user-account profiles or private messages retained.
- Telegram: use a **dedicated** Telegram bot already added with permission to each configured public channel; enter usernames, not invitation links. Poll incoming channel posts only; no Telegram user session, history crawling or global search. Bot polling may conflict with existing webhook/other consumers; do not reuse a general-purpose bot. Unacknowledged Telegram updates are provider-limited.
- Facebook: use an authorized Page-read token and numeric public Page IDs. Published posts without explicit public privacy markers are excluded. No global Facebook search, login automation, private profiles or groups.
- Editable phrase lists for English, Hindi, Bengali and Assamese. Language identifies the configured phrase, not a person's language, location or nationality. India-context filter uses explicit India/payment/brand terms only.
- Results include matched phrases, public post reference, timestamps and exact observed-domain overlap with existing findings. They are session-local (up to 500 leads, expired after 24 hours), not a persistent social-content database or exported dataset. No raw post text/author profile is stored. Only use platform APIs where terms and your organization authorize the use.

## 5 — malicious APK intelligence

- Enable **MalwareBazaar APK** with an authorized abuse.ch Auth-Key to query existing APK metadata (up to 100 recent records per eligible six-hour cycle), not malware binaries. The global feed is labeled separately from India-relevance indicators; name/tag matching is not proof that India was targeted.
- Search by SHA-256, malware family, file name and tags. A local analyst can paste SHA-256 or select an existing APK up to 100 MB to compute SHA-256 in the browser. APK bytes are never uploaded or executed by this application.
- Compare hashes with cached metadata; optional VirusTotal existing-file reputation requires its configured key, external verification enabled, and confirmation to send the hash only. No upload or new scan is submitted. Unknown hashes are not clean verdicts.
- Separate CSV export includes hash/metadata/India signals; no download links or payloads.

## 6 — Reported breach / underground threat intelligence

- Opt-in Ransomware.live API-PRO reports query India (current and previous month) via an authorized API key. Only India-coded organization reporting metadata, public claim labels, report dates, domains and sector context are retained. Claims are not independently verified. No direct onion crawling, marketplace access, leak URLs, screenshots, stolen records, credential data or negotiation content is fetched or stored.
- An analyst may enter an authorized public HTTPS advisory reference, organization and date (no raw stolen data). The reference is stored inertly/defanged without query values and is never fetched by this module.
- Filter by financial-sector context, search and export metadata to CSV. Exact observed-organization domain overlap is a contextual link, not causal attribution.

## 7 — Infrastructure intelligence

- Enable **Infrastructure DNS** and external verification opt-in to collect bounded passive A, AAAA, CNAME and NS records for existing non-benign candidate hostnames. Only public IPs are eligible for routing checks.
- Optional **RIPEstat routing** checks up to two public IPs per host for announced prefixes, ASNs and holder names. ASN holder is not necessarily the actual hosting operator. It cannot identify an attacker.
- Eight candidate hosts per eligible cycle, refreshed after 24 hours; existing DNS/routing observations remain local. Shared exact IP, CNAME or NS on two or more distinct candidate hosts in the preceding 48 hours are grouped. Common shared hosting/CDNs and nameservers are normal: no automatic attribution or increase to the fraud score.
- New dashboard sections, source status, filters and CSV export. Existing V1–V3 URL evidence, reference fingerprints, keys and reviews are preserved, with a pre-upgrade backup.
- No direct target connections, port scans, exploitation or data extraction are performed.

New connectors are disabled on upgrade until selected. Add eligible credentials and public sources in Source & API settings, opt in where required, save, then scan. Provider entitlement and rate limits apply.

| Added source module | Access |
|---|---|
| [X recent search](https://docs.x.com/x-api/posts/search-recent-posts) | Authorized app-only bearer; eligible API plan |
| [Telegram Bot API](https://core.telegram.org/bots/api) | Dedicated bot token and permitted public channels |
| [Meta Page Published Posts](https://developers.facebook.com/docs/graph-api/reference/page/published_posts/) | Authorized Page token, public Page-read permissions |
| [MalwareBazaar APK metadata](https://bazaar.abuse.ch/api/) | Auth-Key; license/terms apply |
| [Google DNS over HTTPS](https://developers.google.com/speed/public-dns/docs/doh/json) | No key; explicit external verification opt-in |
| [RIPEstat network info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info) | No key; explicit opt-in |

## 8 — Fraud assessment and optional AI

- A local explainable grouping consolidates URL findings by exact observed domain and categories such as login/KYC, payment, malware delivery, and brand lookalike. Highest non-benign score is retained; all-reviewed-benign groups are marked as such. Existing scores are not altered by shared hosting, unverified public claims or social co-mentions.
- Optional OpenAI Responses API summarizes a selected domain group's fixed classification category and aggregate counts only in English, Hindi, Bengali or Assamese. It does not transmit domains, URL paths, posts, case notes, source text, or personal identifiers. It uses an authorized API key, configurable model (default gpt-5-mini), request-specific store=false, explicit opt-in and manual confirmation. API billing and provider data handling terms still apply; no automatic AI request occurs. Model output is advisory, cannot change risk scores, and is not verified evidence.
- Without an API key, the offline explainable assessment still operates; it is a heuristic, not trained AI.

## 9 — Investigation and reporting

- Local cases have IDs, status, timeline, non-sensitive analyst notes and snapshots of existing URL, APK, public report or infrastructure metadata. Snapshots store a SHA-256 content hash; this helps verify consistency but is not a tamper-proof forensic chain of custody.
- Choose a case and use Print / Save PDF to create a readable local case report using your browser's print dialog (choose Save as PDF). The report includes evidence snapshots, timestamps, hashes, timeline and copyright notice. Raw social provider content remains session-local; it is not copied into case files.
- Optional Telegram alerts require a separate bot token, numeric authorized chat ID and opt-in. A manual test sends one test message. After a completed monitoring cycle, aggregate new-high-priority domain counts may be sent at most once per hour, deduplicated per destination configuration. No URLs, names, cases or credentials are sent.

## 10 — Integrated monitoring and recovery

- Ten numbered collapsible modules, plus collapsible source/API settings, health, monitoring status and setup information.
- Cross-source views group exact observed domains and show shared infrastructure, existing social-reference matches and report overlap as contextual indicators. Cumulative cycle observations and reported-sector counts are retained locally (up to 180 completed cycles).
- Batch APK/report metadata writes reduce disk overhead. State remains a local JSON profile, not a central database.
- Upgrades retain existing data and create state.pre-v10.json before replacing an older state. Create a verified local snapshot using the backup control. Backups contain API settings and credentials: keep them private and secure. To restore, exit the application, retain a separate copy of current state.json, copy a validated local backup into the same directory as state.json, then relaunch. State from a newer schema is opened read-only.
- Extra API sources are off by default. Enable only providers and data sharing you are authorized to use.

| Added connector | Access |
|---|---|
| [Ransomware.live API-PRO](https://api-pro.ransomware.live/docs) | Authorized API key; public reported metadata |
| [OpenAI Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create) | Authorized API key, eligible paid usage, manual aggregate summary only |
| [Telegram Bot API](https://core.telegram.org/bots/api#sendmessage) | Separate bot token and explicitly authorized numeric chat ID |

## Scope and limitations

The Windows executable is unsigned. Connected feed access depends on your licence, credentials, quotas and provider availability; do not use sensitive institutional keys without approval. Findings are leads, not proof of a crime. Verify configured allowlists before deployment. Live provider connectivity and detection accuracy have not been validated using production credentials. API setup may need approved public-content access or paid plans; the application does not bypass access controls. The app intentionally does not visit suspicious websites. Keep the app running and monitor provider health.

## Build from source

Go 1.22 or later; no third-party dependencies.

```sh
go test ./...
go run .
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o IndiaFraudWatch.exe .
```

On Windows, `go build -o IndiaFraudWatch.exe .` builds natively. The source is organized into passive source adapters, classification, evidence storage, verification and a browser dashboard. V10 retains local JSON persistence rather than SQLite to eliminate dependencies for the cross-platform build. Upgrades will migrate to a versioned database as required.

© Gulshan Kumar — All rights reserved.
