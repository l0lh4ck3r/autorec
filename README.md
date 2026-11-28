# AutoRec v2

AutoRec is a reconnaissance framework for bug bounty and security testing.
It finds the assets of a target, analyses its JavaScript, and reports what it finds.
It has a FastAPI backend, a React dashboard, a command-line interface (CLI), an MCP server and browser extensions.

AutoRec v2 is a full rebuild of AutoRec v1. The v1 code stays available at the `v1.0` tag.

> **WARNING:** Scan only the targets that you have permission to test.
> Read the rules of each bug bounty program before you start a scan.

## Contents

1. [What AutoRec does](#1-what-autorec-does)
2. [Quick start](#2-quick-start)
3. [Use the dashboard](#3-use-the-dashboard)
4. [Scan types and profiles](#4-scan-types-and-profiles)
5. [Program files (scope and rules)](#5-program-files-scope-and-rules)
6. [JavaScript intelligence](#6-javascript-intelligence)
7. [Findings, validation and reports](#7-findings-validation-and-reports)
8. [Monitoring and alerts](#8-monitoring-and-alerts)
9. [Other ways to use AutoRec](#9-other-ways-to-use-autorec)
10. [Security](#10-security)
11. [Local development](#11-local-development)
12. [API reference](#12-api-reference)
13. [Troubleshooting](#13-troubleshooting)
14. [Known limits](#14-known-limits)
15. [Changes from AutoRec v1](#15-changes-from-autorec-v1)

---

## 1. What AutoRec does

| Area | What AutoRec does |
|---|---|
| Asset discovery | Finds subdomains, IP ranges (ASN), live hosts, open ports, cloud buckets and mobile apps. |
| Crawl and archives | Crawls live hosts and collects old URLs from web archives. |
| JavaScript analysis | Downloads JavaScript, JSON and source maps. Extracts API paths, GraphQL operations, packages, cloud assets, secrets and more. |
| Vulnerability checks | Runs nuclei, subdomain takeover checks, CORS checks, TLS checks and path brute force. Finds DOM XSS leads in JavaScript. |
| Exposure checks | Finds npm packages that anyone can register, missing or public S3 and Google Cloud Storage buckets, expired domains, and secret-looking frontend environment variables. |
| Outdated software | Flags software versions whose support has ended (endoflife.date), and lists possible CVEs for detected versions. |
| Prioritization | Scores each finding. Gives a higher score to CVEs that attackers use now (CISA KEV and EPSS). |
| Validation | Checks a finding again on the live target before you report it. |
| Triage | Shows each finding once across all scans, with open or resolved status. Remembers which findings you reported or dismissed. |
| Monitoring | Scans a target again on a schedule and tells you what is new. |
| Alerts | Sends new findings to Discord, Slack, Telegram, Jira or Linear. |

---

## 2. Quick start

You need Docker with Docker Compose.

1. Clone the repository:

   ```bash
   git clone https://github.com/l0lh4ck3r/autorec.git
   ```

2. Go to the project folder:

   ```bash
   cd autorec
   ```

3. Build and start AutoRec:

   ```bash
   docker compose up -d --build
   ```

4. Open the dashboard at <http://127.0.0.1:8081>.

The API is at <http://127.0.0.1:8000>.
Both addresses are on your computer only.

> **NOTE:** On the first scan, nuclei downloads its templates. This takes approximately one minute.
> AutoRec keeps the templates in a Docker volume. A rebuild does not delete them.

To stop AutoRec:

```bash
docker compose down
```

Your scan history stays in the `autorec_data` volume.

### 2.1 Update an earlier version

1. Wait until no scan is running. A restart stops running scans.
2. Get the new code, then run `docker compose up -d --build`.
3. Reload the dashboard. If it still looks old, do a hard reload one time (Ctrl+Shift+R).

Then do these checks:

- **If you used custom headers before this version**, some tools could send them to other hosts. This includes `quick` scans and finding validation. End those login sessions and replace those keys.
- **Scans that completed before this version keep their header values.** Delete those scans to remove them.
- **Do not rescan or resume an old scan of a shortened IP address** (a target such as `1.1`). Stop its monitoring and start a new scan with the full address.
- **Earlier versions did not run `ffuf` or `dalfox`.** A result of zero from them was not a clean result. Scan again.
- CORS and `dalfox` findings now have stable evidence. The first scan after the update reports them as new one time.
- The dashboard now opens on **Overview**. Findings from scans before this version show as **resolved** when a later completed scan of the same type no longer reports them, so older URL findings with changed evidence can appear resolved once.

---

## 3. Use the dashboard

### 3.1 Guide mode and Pro mode

Use the **Guide / Pro** switch at the bottom of the page list on the left.

| Mode | For | What you see |
|---|---|---|
| **Guide** | New users | Each scan type, profile and result category has a short explanation. The scan options are closed. |
| **Pro** | Experienced users | All scan options are open. The explanations are hidden. |

### 3.2 Start a scan

1. Click **+ New scan** (on Overview or the Scans page). Select a scan type: **Domain**, **URL**, **Code** or **Bulk**.
2. Type the target, the URLs or the code.
3. For a Domain or Bulk scan, select a profile.
4. If necessary, open **Options** and change the settings (see [4.3](#43-scan-options)).
5. Click **Run scan**.

The pipeline row shows each module. The **Console** tab shows the live output.

### 3.3 Read the results

The **Scans** page lists each target once, with its newest scan: type, open findings by severity, URLs, re-scan schedule, when it ran and its status. Search by target, or filter by status or scan type.

Click a target to open its newest scan in a panel over the list. Use the menu next to the status to open an earlier scan of the same target. Press Escape or **Close** to go back to the list.

| Tab | Contents |
|---|---|
| Overview | Coverage (URLs, assets, technologies, JS intel), the settings the scan ran with, open findings by severity, and the findings to review first. |
| Console | The live log of the scan. A running scan opens here. |
| Assets | Subdomains, hosts, ports and services. **NEW** marks assets that the previous scan did not find. |
| URLs | All URLs that the scan collected. |
| Tech | The technologies on each host. |
| Findings | All findings, with the highest score first. Use **Validate**, **Draft report** and the triage menu here. |
| JS Intel | Data from JavaScript files, sorted into categories (see [section 6](#6-javascript-intelligence)). |
| Secrets | Keys and tokens from TruffleHog and from your custom rules. |
| Params | Parameters that arjun found. |
| Screenshots | Screenshots of live hosts. |

The strip above the tabs compares the scan with the previous scan of the same target.

### 3.4 Scan actions

Each scan has these controls in its top bar:

- **Monitoring:** Scan again every 6 hours, every day or every week.
- **Rescan:** Do the same scan again now, with the same inputs and options.
- **Delete:** Remove a finished scan, its results and its output files. You cannot undo this. Stop a running scan before you delete it.
- **Export:** Download findings, intel, URLs or assets as CSV or JSON.

### 3.5 Other pages

The dashboard opens on **Overview**. The page list on the left stays visible on every page, so **Overview** is one click away from an open scan. On a narrow window it becomes a bar at the top. Start a scan with **+ New scan** on Overview or on the Scans page.

| Page | Use it to |
|---|---|
| Overview | See open findings across all targets: by severity, by category, by age and by target. See what is new, what was resolved and which recent scans had problems. Click a number to open the matching findings. |
| Findings | See each finding once across all scans. Filter by status, severity, category, target or text. Click a row to see when the finding was first and last seen, in which scans, and to validate or triage it. **Export CSV** saves the filtered list. |
| Scans | Start scans and read the results of one scan (section 3.3). |
| Search | Find which file, in which scan, contains a value. For example, an API path or a key prefix. |
| Rules | Add your own secret patterns. Test a pattern on sample text before you save it. |
| Monitoring | See all monitored scans. Stop a monitored scan. |

**Finding status** on the Findings page:

| Status | Meaning |
|---|---|
| Open | The newest completed scan still reports it. |
| Resolved | Each type of scan that reported it (for example `deep` and `quick`) later completed without it. A `partial` or failed scan never resolves a finding. |
| Reported, Dismissed | Your triage decision. Dismissed means false positive or duplicate. |

---

## 4. Scan types and profiles

### 4.1 Scan types

| Scan type | Input | What it does |
|---|---|---|
| **Domain** | One domain, for example `example.com` | Runs a full profile on the domain and its subdomains. |
| **URL** | One or more page or file URLs | Gets each page, records its headers and follows each script on the page. |
| **Code** | Pasted code or files (maximum 20 files, 5 MB) | Analyses the code. AutoRec does not send data to the target. |
| **Bulk** | Many domains and URLs, one on each line | Starts one scan for each domain and one scan for each program of the URLs. |

A URL scan puts the hosts that you give into its scope.
The `out_of_scope` list of the program file always has priority.
AutoRec does not add internal addresses to the scope.

When the maximum number of scans is running, new Bulk scans wait in the queue.
AutoRec starts them when a scan is complete.

### 4.2 Profiles

| Profile | Modules | Use it for |
|---|---|---|
| `quick` | subfinder, crt.sh, dnsx, naabu, httpx, CORS check, nuclei, prioritization | A fast first look at a target. |
| `deep` | All modules: the crawl, archives, JavaScript analysis, exposure checks, brute force, screenshots, subdomain permutation (alterx), service fingerprint (nerva), WAF detection (wafw00f), vulnerable-library check (retire.js), exposed-`.git` dump, GraphQL checks (graphql-cop), archived JavaScript (waymore) and possible CVEs for detected versions (vulnx) | A complete scan. It takes longer. |
| `passive` | Passive sources only: subdomain sources, certificate logs, archives, GitHub, app stores, DNS and Shodan InternetDB | Programs that do not permit active testing. AutoRec sends no packets to the target hosts. |
| `cve_watch` | nuclei with the newest templates only | A daily check for new CVEs (see [section 8](#8-monitoring-and-alerts)). |
| `url_scan`, `code_scan` | Input, JavaScript analysis, exposure checks | URL scans and code scans. You cannot select them for a domain. |

To add a profile, edit `backend/app/config/profiles.yaml`.

### 4.3 Scan options

| Option | Default | Description |
|---|---|---|
| Crawl depth | 3 | How many links deep katana crawls (1 to 5). |
| Max files | 200 | The maximum number of JavaScript files to download (1 to 2000). Above this limit, `.js` and `.mjs` files go first, then other code, maps and JSON, then pages. If 10% or more of the downloads get no answer, the scan is `partial`. |
| File types | `.js .mjs .map .json` | The file types to collect. You can add `.txt .xml .html .php .aspx .xhtml`. |
| Keywords | None | Words to find in JavaScript. The JS Intel tab shows each match with its context. |
| Extra headers | None | Headers for each request, for example a session cookie. Use them for scans as a logged-in user. |
| Retry blocked files as a browser | Off | Tries a blocked file again one time, with a browser User-Agent. |
| Re-scan | Off | Scans again on a schedule. |

> **CAUTION:** Some programs do not permit you to bypass their web application firewall (WAF).
> Read the program rules before you set **Retry blocked files as a browser**.

The API shows extra headers as `••••`. It does not show their values.

The database keeps the header values as plain text only while AutoRec needs them. When a scan completes, AutoRec removes them. It keeps them for a scan that you can resume (`partial`, `failed`, `stopped` or `stalled`) and for a monitored scan. To run a completed scan again with headers, start a new scan. Headers in a program file stay in that file.

Scans that completed before this version keep their headers. Delete those scans to remove them.

### 4.4 Scan status

| Status | Meaning |
|---|---|
| `queued` | The scan waits for a free slot. |
| `running` | The scan is in progress. |
| `completed` | All modules completed. |
| `partial` | One or more modules failed or did not run. The reason is shown on the scan. Click **Resume scan** to try again. |
| `stalled` | Modules have a dependency cycle. |
| `failed` | The scan stopped because of an error. |

### 4.5 Time limits

Each module has a time limit. When a module reaches its limit, AutoRec stops it.
AutoRec keeps the partial results and marks the scan `partial`.

| Module | Default limit | `quick` profile | `deep` profile |
|---|---|---|---|
| nuclei | 600 s | 1800 s (30 min) | 3600 s (60 min) |
| katana | 600 s | Not used | 1200 s (20 min) |
| javascript, subdomain_takeover | 600 s | Not used | 600 s |
| Most other modules | 300 s or less | Default | Default |

You can change a time limit in two places:

| File | Applies to |
|---|---|
| `backend/app/config/profiles.yaml` | Each scan that uses the profile. |
| `backend/programs/<target>.yaml` | Each scan of that target. This file has priority over the profile. |

To change a time limit, add a `timeouts` block with the module name and the time in seconds:

```yaml
timeouts:
  nuclei: 7200     # 2 hours
  katana: 1800
```

- The value must be a whole number from 30 to 86400 (24 hours).
- The module name must be a module in `profiles.yaml`.
- A change to a program file applies to the next scan. You do not have to restart AutoRec.
- A change to `profiles.yaml` applies after you rebuild: `docker compose up -d --build`.

To continue a scan that reached a time limit, click **Resume scan**.
AutoRec runs again only the modules that did not complete.

---

## 5. Program files (scope and rules)

A program file tells AutoRec the scope and the rules of a bug bounty program.

1. Copy the example file:

   ```bash
   cp backend/programs/example.com.yaml.example backend/programs/example.com.yaml
   ```

2. Change the file name to the target domain.
3. Fill in the settings from the program brief.

If a target has no program file, the scope is the target and its subdomains. No limits apply.

| Setting | Description |
|---|---|
| `in_scope`, `out_of_scope` | Host patterns or IP ranges (CIDR). `out_of_scope` always has priority. AutoRec does not scan or store out-of-scope hosts. |
| `rate_limit` | The maximum HTTP requests each second. When you set it, active modules run one at a time, and a second scan of the same program waits for the first. Finding validation and a CLI scan that runs beside the API do not wait. `wafw00f`, `subzy` and the `git-dumper` download have no rate limit option, so AutoRec skips them. It still reports an exposed `.git`, and `nuclei` still checks for subdomain takeover. |
| `port_rate` | The maximum naabu packets each second. |
| `headers` | Headers for each request, for example `X-Bug-Bounty: your-name`. With any custom header, from here or from the scan options, some checks are skipped or follow no redirects (see [10.3](#103-secret-handling)). `subzy` cannot send headers, so it is skipped. |
| `active_allowed` | Set to `false` if the program does not permit active testing. AutoRec then permits only passive profiles. |
| `intrusive_allowed` | Set to `true` to permit intrusive testing. AutoRec then runs the fuzzers (`nuclei_dast` and `dalfox`), which send attack payloads. The default is `false`, so these modules do not run. Make sure that the program permits this. |
| `verify_secrets` | Set to `true` to let TruffleHog test found keys with their provider. This uses the key. Make sure that the program permits it. |
| `keywords` | Words to find in JavaScript, in each scan of the target. |
| `github_orgs` | The GitHub organizations that the GitHub module scans. |
| `rescan_hours`, `rescan_profile` | Scan the target again after this number of hours, with this profile. |
| `cve_watch_hours` | Run the `cve_watch` profile after this number of hours. |
| `webhook` | The address for alerts. Keep this address secret. |
| `jira`, `linear` | Create issues for new findings (see [8.3](#83-issues-in-jira-and-linear)). |
| `timeouts` | Time limits for modules, in seconds, for this target (see [4.5](#45-time-limits)). |

When you set a `rate_limit`, nuclei uses only the templates for the technology of each host.

> **NOTE:** AutoRec reads program files as user ID 10001 in the container.
> If you set the file permissions to 600, run `chown 10001 backend/programs/*.yaml`.

To create program files from public bug bounty programs, run:

```bash
python -m app.cli sync-scope hackerone <handle>
```

You can also use `bugcrowd`, `intigriti` and `yeswehack`.
Add `--rescan-hours 24` to schedule scans of new targets.
Examine each file that this command writes.

The command above uses a public dataset, so it finds public programs only.
To get private programs too, use [bbscope](https://github.com/sw33tLie/bbscope) with your own platform account:

1. Install bbscope on your computer: `go install github.com/sw33tLie/bbscope/v2@latest`.
2. Put your platform credentials in `~/.bbscope.yaml`. AutoRec does not read or store them.
3. Run:

```bash
python -m app.cli sync-scope hackerone <handle> --source bbscope
```

Add `--private-only` to poll only private programs. This is faster.
You can also use `immunefi` with `--source bbscope`.
To use output that you saved before, add `--from-file <file>`. Save it with `bbscope poll h1 -o tcu -d '\t' --oos > <file>`.

---

## 6. JavaScript intelligence

The `javascript` module downloads JavaScript, JSON and source maps from the target.
It then extracts the data in the table below.
AutoRec keeps each value with the name of the file that contains it.

| Category | What AutoRec extracts |
|---|---|
| API paths | API endpoints (jsluice, or a regular expression if jsluice is not installed). |
| GraphQL | Queries, mutations, subscriptions and fragments, from source code and from compiled code. |
| npm packages | Package names from `node_modules` paths and from `require` and `import`. |
| Cloud assets | S3, Google Cloud Storage and Azure buckets. CloudFront, API Gateway, Firebase and other cloud hosts. |
| Referenced domains | All hosts in URLs. AutoRec adds in-scope hosts to the assets. dnsx resolves them in the next scan. |
| Internal addresses | `localhost`, private IP addresses and internal host names such as `*.internal`. |
| Parameters, emails, GUIDs | Values in URLs and strings. |
| Social links, ports, files | Social media links, URLs with a non-standard port and URLs to files such as `.sql` or `.zip`. |
| PII | Phone numbers and card numbers. AutoRec keeps only the last 4 digits of a card number. |
| Keywords | Your keywords, with the text around them. |
| Custom rules | Matches for your own patterns. AutoRec keeps a shortened value only. |
| Response headers | The headers of the pages in a URL scan. |
| Client-side risks | DOM XSS leads: a value from the URL, referrer, cookie or window name reaching `innerHTML`, `eval`, `document.write` or similar in one statement. Also `message` listeners that never check `event.origin`. These are leads: confirm them in a browser. |
| Frontend env vars | Build variables such as `NEXT_PUBLIC_*`, `VITE_*` and `REACT_APP_*`. A value with a secret-like name or shape is shortened and becomes a Medium finding. |

### 6.1 Source maps

AutoRec follows the source map of each JavaScript file, if the map is in scope.
It also reads source maps in the file (data URLs).
It analyses the original source code in the map in the same way as the JavaScript file.

### 6.2 Exposure checks

The `js_exposure` module examines what the JavaScript refers to.
It sends requests to the npm registry, to RDAP (domain registration data), to Amazon S3 and to Google Cloud Storage only.
It does not send requests to the target.

| Check | Finding |
|---|---|
| npm package is not on the public registry | Anyone can register the name (dependency confusion). |
| S3 or GCS bucket does not exist | Anyone can create the bucket (takeover). |
| S3 or GCS bucket lists its contents | Anyone can read the file list. |
| Domain is not registered or is expired | Anyone can buy the domain. |
| Internal addresses in the code | The code shows internal infrastructure. |

Azure storage accounts are listed in **Cloud assets** but are not checked.

### 6.3 End-of-life software

The `eol_check` module (in the `deep` profile) reads the versions that httpx detected, such as `PHP:7.4.33`.
It asks endoflife.date whether that release line still gets security fixes.
It sends only product names, never the target. It makes one Low finding for each host.
If a lookup fails, the scan is `partial`.

> **CAUTION:** Do not publish a package or create a bucket to prove a finding.
> Most programs do not permit it. Report the finding.

### 6.4 Custom rules

You can add your own secret patterns on the **Rules** page.
A pattern is a Python regular expression.

1. Type a name, a pattern and a severity.
2. Type sample text and click **Test pattern**.
3. Click **Add rule**.

The rule applies to each scan after you add it.

AutoRec does not accept patterns that can be very slow, for example `(a+)+`.
A rule runs in a separate process with a time limit. If a rule is too slow, AutoRec stops it and marks the scan `partial`.

### 6.5 Reverse search

Use reverse search to find which file contains a value.

- In the dashboard, open **Search**, or click **All scans** on a JS Intel row.
- In the CLI, run `python -m app.cli search /api/admin`.

---

## 7. Findings, validation and reports

### 7.1 Scores

Each finding has a severity and a score from 0 to 100.

- A CVE in the CISA KEV list gets a score of 100.
- A CVE with an EPSS value of 0.088 or more gets a score of 90 or more.
- AutoRec sends only CVE IDs to these services.

A finding with the source `correlation` is an **unconfirmed** lead: a word such as `admin` or `backup` is in a URL, often one from a web archive. Nothing checked it.

- `.git`, `.env`, private key and `wp-config` leads are Medium. All others are Low.
- Their score is below 70, so they send no alert and open no issue. Check them in the **Findings** tab.
- AutoRec keeps one lead for each path. It removes the query, unless only the query contains the word.
- Click **Validate** before you report one.

### 7.2 Triage

Use the menu on each row of the **Findings** tab to mark a finding as **Reported**, **False positive** or **Duplicate**.
The decision applies to the same finding in each scan of the target. It stays when you delete a scan.

- The table hides false positives and duplicates. Click **Dismissed** to see them.
- A finding with a decision sends no new alert and opens no new issue.
- The top-findings list (`get_triage` in MCP) does not include it.

### 7.3 Validation

Click **Validate** on a finding to check it again on the live target.
AutoRec uses the scope, headers and rate limit of the program.

| Result | Meaning |
|---|---|
| `confirmed` | The finding is still there. |
| `not_reproduced` | The finding is gone, or the page is a 404 page. |
| `unverifiable` | There is no live URL to test, the URL is out of scope, or the program does not permit active testing. |

### 7.4 Report drafts

For a confirmed finding, click **Draft report**.
AutoRec writes a Markdown draft. You must write the impact.

---

## 8. Monitoring and alerts

### 8.1 Scheduled scans

You can schedule scans in two ways:

- In the dashboard, set **Re-scan** in the options or in the top bar of a scan.
- In a program file, set `rescan_hours` and `rescan_profile`.

Set `cve_watch_hours: 24` to check the live hosts every day with the newest nuclei templates.

AutoRec compares each scan with the previous scan of the same kind.
These new items become findings with a score of 70:

- New API paths on a host.
- New npm packages, GraphQL queries and mutations.
- New cloud assets, referenced domains and internal addresses.

AutoRec compares URL scans and code scans only with earlier scans of the same kind.

> **NOTE:** Run only one API worker. Each worker starts its own scheduler.

### 8.2 Webhook alerts

Set `webhook` in the program file. After each scan, AutoRec sends what is new since the previous scan:

- New live hosts, open ports and HTTP services.
- New technologies.
- New findings with a score of 70 or more.

AutoRec supports Discord, Slack, Telegram and services that accept `{"text": ...}`.
If there is nothing new, AutoRec sends no message.
If an alert fails, the scan does not fail.

### 8.3 Issues in Jira and Linear

AutoRec can create one issue for each new finding with a score of 70 or more.
It creates a maximum of 10 issues for each scan.

1. Add a `jira` or `linear` block to the program file. The example file shows the settings.
2. Put the API token in an environment variable, for example `AUTOREC_JIRA_TOKEN`.
3. Write the name of that variable in `token_env`.

> **WARNING:** Do not write the token in the program file.

### 8.4 Automatic cleanup

AutoRec keeps all scans. To remove old scans automatically, set `AUTOREC_RETENTION_DAYS` in `docker-compose.yml`, for example `30`.
AutoRec then deletes each scan that finished more than that number of days ago, with its output files. You cannot undo this.
AutoRec always keeps the newest scan of each target and profile, and each scan that monitoring follows.

---

## 9. Other ways to use AutoRec

### 9.1 Command-line interface

Run these commands in the `backend` folder:

| Command | Description |
|---|---|
| `python -m app.cli scan example.com --profile deep` | Scan a domain. |
| `python -m app.cli scan-urls https://app.example.com/ https://app.example.com/main.js` | Scan pages or files. |
| `python -m app.cli scan-code dist/bundle.js` | Scan local files. |
| `python -m app.cli search /api/admin` | Find which file contains a value. |
| `python -m app.cli resume 12` | Run again the modules that scan 12 did not complete. |
| `python -m app.cli profiles` | Show the profiles. |

### 9.2 AI triage with MCP

The MCP server lets Claude Code, or another MCP client, use AutoRec.
Start the backend first.

To use the local backend:

```bash
cd backend
claude mcp add autorec -- "$PWD/.venv/bin/python" -m app.mcp_server
```

To use the Docker backend:

```bash
claude mcp add autorec -- docker compose -f "$PWD/../docker-compose.yml" exec -T backend python -m app.mcp_server
```

| Tools | Purpose |
|---|---|
| `start_scan`, `scan_urls`, `scan_code`, `resume_scan` | Start scans. |
| `list_scans`, `get_scan`, `list_profiles` | Read scans and profiles. |
| `get_triage`, `get_findings`, `get_new_assets`, `get_favicon_groups` | Read results. |
| `get_js_intel`, `reverse_search` | Read JavaScript intelligence. |
| `validate_finding`, `draft_report` | Check a finding and write a report draft. |

The `triage_scan` prompt ranks the top findings, validates each one and reports only the confirmed findings.
It does not submit reports.

### 9.3 Browser extension (Chrome and Firefox)

The extension is in `extensions/browser`. It can:

- Scan the page that is open now (**Scan this page now**).
- Collect the JavaScript files that you load from domains on your watch list. Click **Send** to scan them.

The extension sends nothing until you click a button.

To install the extension:

1. In Chrome, open `chrome://extensions` and set **Developer mode** to on.
2. Click **Load unpacked** and select the `extensions/browser` folder.
3. In Firefox, open `about:debugging`, click **Load Temporary Add-on** and select `manifest.json`.
4. Open the extension. If it shows an origin error, copy the origin that it shows.
5. Add that origin to `AUTOREC_ALLOWED_ORIGINS` in `docker-compose.yml`.
6. Run `docker compose up -d` again.

### 9.4 Burp Suite extension

The extension is `extensions/burp/autorec_burp.py`. It uses Jython 2.7.

1. In Burp, set the Jython standalone JAR in **Extensions > Settings**.
2. Open **Extensions > Installed** and click **Add**.
3. Set the extension type to **Python** and select `autorec_burp.py`.

To scan requests, right-click them and select **Send to AutoRec (URL scan)**.
To collect files automatically, open the **AutoRec** tab and select passive capture.
Burp collects JavaScript, JSON and source maps from in-scope hosts only.

---

## 10. Security

### 10.1 Access control

By default the API has no login. Use it on your own computer only.
These controls stop other web pages from using the API:

- Only the dashboard origins can call the API (`AUTOREC_ALLOWED_ORIGINS`).
- The `Host` header must be `127.0.0.1` or `localhost` (`AUTOREC_ALLOWED_HOSTS`). This stops DNS rebinding.
- Each request that changes data must have the `X-AutoRec-Client` header.
- A maximum of 3 scans can run at the same time (`AUTOREC_MAX_RUNNING_SCANS`).
- The `/screenshots/` path gives access to screenshot images only.

If you use the dashboard on a different address, add that address to the two environment variables.

#### API token

The controls above stop web pages. They do not stop other programs on your computer. To require a token:

1. Make a long random value, for example with `openssl rand -hex 32`.
2. Put `AUTOREC_API_TOKEN=<value>` in a `.env` file next to `docker-compose.yml`.
3. In `docker-compose.yml`, remove the `#` before `AUTOREC_API_TOKEN`.
4. Run `docker compose up -d`.

The dashboard then asks for the token. Type the same value in the **API token** box of the browser extension or the Burp extension. The MCP server reads `AUTOREC_API_TOKEN` from its environment.

The token does not add encryption. Do not put the API on a network without HTTPS.

### 10.2 Scope protection

- AutoRec does not scan internal addresses (loopback, LAN, cloud metadata, CGNAT).
  This is also true when an in-scope name resolves to an internal address.
- To scan an internal range, add it to `in_scope`, for example `10.0.0.0/8`.
- An IP address target is in scope by itself only. An internal IP address needs an `in_scope` entry.
- AutoRec checks each redirect of a URL scan. It does not follow a redirect to an out-of-scope or internal address.
- dnsx always removes wildcard DNS results.

### 10.3 Secret handling

- AutoRec never sends custom headers to cloud storage providers when it looks for buckets.
- Custom headers can hold session cookies. Some tools can send them to other hosts. With custom headers, AutoRec therefore:
  - takes no screenshots (Chrome sends the headers to third-party hosts);
  - skips the headless crawl (`katana` does not send the headers in headless mode);
  - skips the GraphQL checks (`graphql-cop` always follows redirects);
  - does not follow redirects in `katana`, `arjun` and `nuclei`;
  - skips the `nuclei` templates `rdap-whois`, `intercom-identity-misconfiguration` and `google-gemini-key-exposure`, which contact outside services.
- Only the AutoRec user can read the database and the scan folders.
- AutoRec keeps only a shortened value of each secret, for example `AKIA…2KMH`.
- Live tool output that can contain secrets does not go to the event log.
- CSV exports add `'` before cells that start with `=`, `+`, `-` or `@`. This stops spreadsheet formulas.

### 10.4 Container hardening

- The backend runs as the user `autorec` (ID 10001) with no Linux capabilities.
- The start script sets up a firewall as root. Then it removes all root permissions.
- The firewall blocks connections to private, link-local, CGNAT and multicast ranges.
- If the firewall setup fails, the container does not start.
- The base images, downloads and Go tools have fixed versions and checksums.

> **CAUTION:** Set `AUTOREC_EGRESS_FILTER=0` only if a program puts internal ranges in its scope.

### 10.5 Intrusive testing

The fuzzers `nuclei_dast` and `dalfox` send attack payloads. They do not run unless a program file sets `intrusive_allowed: true`. The default is off.

`nuclei_dast` tests the safer classes first: reflected XSS, open redirect, CRLF, SSTI and SSRF. To add the riskier classes, set `AUTOREC_DAST_TAGS` in `docker-compose.yml`, for example `xss,redirect,crlf,ssti,ssrf,sqli,lfi`.

> **WARNING:** Confirm that the program permits automated fuzzing before you turn this on.

### 10.6 Out-of-band callbacks

Some nuclei templates and dalfox's blind XSS test for bugs with an out-of-band callback (OAST). Without configuration, these callbacks go to ProjectDiscovery's public interactsh servers, which then see the callback data.

To keep the data on your own infrastructure, run your own interactsh server and set these in `docker-compose.yml`:

- `AUTOREC_INTERACTSH_SERVER` — the address of your server, for example `https://oast.your-domain.com`.
- `AUTOREC_INTERACTSH_TOKEN` — the authentication token, if your server needs one.

Set `AUTOREC_INTERACTSH_SERVER` to `off` to skip all OAST templates instead.

---

## 11. Local development

### 11.1 Backend

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 11.2 Dashboard

Use a second terminal:

```bash
cd frontend
npm install
AUTOREC_API_URL=http://localhost:8000 npm run dev
```

### 11.3 Recon tools

These tools must be on your `PATH`:
subfinder, dnsx, httpx, naabu, tlsx, katana, gau, ffuf, nuclei, gowitness, subzy, trufflehog, jsluice, arjun, alterx, nerva, dalfox, wafw00f, git-dumper, retire (retire.js), vulnx, waymore and graphql-cop.
bbscope is optional. Install it only to sync private program scopes (see section 5).

If a tool is missing, AutoRec skips its module and shows a warning. The scan continues.
If a tool fails or runs out of time, AutoRec marks the scan `partial` and shows the exit code.

Use the tool versions in `backend/Dockerfile`. Other versions can reject the options that AutoRec uses. For example, the `dalfox` module needs version 3.
AutoRec gets Wayback Machine URLs and ASN data itself. These need no tool.

### 11.4 Tests

```bash
cd backend
.venv/bin/python -m pytest -q
```

The tests need `pytest` (`pip install pytest`). They need no recon tools and send nothing to a target.

GitHub Actions runs the backend tests and the dashboard build on each pull request. It also reports known vulnerabilities in the dependencies. Read the log of the `audit` job: it does not fail the build.

### 11.5 Project structure

```text
backend/app/
  core/          Engine, tool runner, event bus, scan state
  modules/       One file for each recon module
  correlation/   Rules and scores for URLs
  db/            Database access (each query is limited to one scan)
  api/           REST API and WebSocket
  services/      Scans, scheduler, alerts, issue trackers, validation
  cli.py         Command-line interface
  mcp_server.py  MCP server
frontend/src/    React dashboard
extensions/      Browser extension and Burp Suite extension
docs/            Plans and design notes
.github/         GitHub Actions: tests, dashboard build, dependency audit
```

---

## 12. API reference

### 12.1 Scans

| Request | Description |
|---|---|
| `POST /api/scans {target, profile, options}` | Start a domain scan. |
| `POST /api/scans {mode: "url", urls}` | Start a URL scan. |
| `POST /api/scans {mode: "code", code: [{name, content}]}` | Start a code scan. |
| `POST /api/scans {mode: "bulk", lines, profile}` | Start or queue many scans. |
| `GET /api/scans` | List the scans. Add `counts=true` for each scan's URL count and finding counts by severity. |
| `GET /api/scans/{id}` | Get the status and the counts of a scan. |
| `POST /api/scans/{id}/stop` | Stop a running or queued scan. |
| `POST /api/scans/{id}/resume` | Run again the modules that did not complete. |
| `POST /api/scans/{id}/rescan` | Do the scan again with the same inputs. |
| `DELETE /api/scans/{id}` | Delete a finished scan and its output files. |
| `POST /api/scans/{id}/monitor {hours}` | Set the scan interval. Use `0` to stop. |
| `GET /api/monitors` | List the monitored scans. |
| `WS /ws/scans/{id}` | Get live progress events. |

### 12.2 Results

| Request | Description |
|---|---|
| `GET /api/scans/{id}/assets`, `urls`, `technologies`, `findings`, `screenshots`, `events` | Get the results of a scan. |
| `GET /api/scans/{id}/diff?against={other_id}` | Get the new assets, URLs and technologies since a different scan. |
| `GET /api/scans/{id}/triage?limit=10` | Get the top findings, one for each title. |
| `GET /api/scans/{id}/favicons` | Get the hosts, grouped by favicon hash, with a Shodan query. |
| `GET /api/scans/{id}/intel` | Get the number of values in each JS Intel category. |
| `GET /api/scans/{id}/intel/{category}?q=&offset=&limit=` | Get the values of one category. |
| `GET /api/search?q=&category=` | Reverse search in all scans. |
| `GET /api/scans/{id}/export?kind=&format=` | Export `findings`, `intel`, `urls` or `assets` as `csv` or `json`. |

### 12.3 Findings and rules

| Request | Description |
|---|---|
| `GET /api/findings` | Each finding once across all scans, with `status`, `first_seen`, `last_seen` and `scans`. Filters: `status` (`open`, `resolved`, `reported`, `dismissed`, `false_positive`, `duplicate`), `severity`, `category`, `target`, `q`, `limit`. |
| `GET /api/overview?days=30` | The numbers on the Overview page. |
| `POST /api/findings/{id}/validate` | Check a finding again on the live target. |
| `POST /api/findings/{id}/triage {status}` | Set `false_positive`, `duplicate`, `reported` or `null`. |
| `POST /api/login {token}` | Get the dashboard session cookie, when a token is set. |
| `GET /api/findings/{id}/report` | Get a report draft for a confirmed finding. |
| `GET /api/rules`, `POST /api/rules` | List or add custom rules. |
| `POST /api/rules/test {pattern, sample}` | Test a pattern on sample text. |
| `POST /api/rules/{id} {enabled}` | Turn a rule on or off. |
| `DELETE /api/rules/{id}` | Delete a rule. |

---

## 13. Troubleshooting

| Problem | Cause | What to do |
|---|---|---|
| `docker compose` shows `failed to connect to the docker API at unix:///run/user/1000/podman/podman.sock` | `DOCKER_HOST` points to a Podman socket that is not running. | Run `env -u DOCKER_HOST docker compose up -d --build`. To fix it permanently, remove `DOCKER_HOST` from your environment. |
| The browser extension shows an origin error | The API does not know the origin of the extension. | Add the origin to `AUTOREC_ALLOWED_ORIGINS` (see [9.3](#93-browser-extension-chrome-and-firefox)). |
| "Too many scans are running" (HTTP 429) | 3 scans are running. | Wait for a scan to complete, or use a Bulk scan to queue scans. |
| "That upload is too large" (HTTP 413) | The code is larger than 5 MB. | Scan fewer files at a time. |
| The `waybackurls` module fails with HTTP 429 | The Wayback Machine limits your requests. | Wait, then click **Resume scan**. |
| The nuclei module fails with no templates | nuclei cannot download its templates. | Make sure that the container can connect to the internet. Then start the scan again. |
| A scan is `partial` | A tool is missing, timed out or failed. | Read the reason on the scan. Install the tool if necessary, then click **Resume scan**. |
| `nuclei timed out after 600s; results are partial` | nuclei did not complete in its time limit. | Increase `timeouts: {nuclei: <seconds>}` (see [4.5](#45-time-limits)). Then click **Resume scan**. |
| A scan shows `<tool> exited with code N` | The tool failed, so its results are missing or incomplete. Common causes are no internet access (`retire`, `vulnx`) or a different tool version. | Fix the cause, then click **Resume scan**. |
| `git-dumper exited with code 1` | The `.git` folder could be downloaded only in part. AutoRec still reports that it is exposed. | Examine the folder by hand. |
| The dashboard asks for an API token | `AUTOREC_API_TOKEN` is set. | Type the value from your `.env` file (see [10.1](#101-access-control)). |
| A scan waits with `another scan of ... is using its rate limit` | The program has a `rate_limit`, so its scans take turns. | Wait. |
| There are no screenshots, headless crawl or GraphQL checks | The scan uses custom headers (see [10.3](#103-secret-handling)). | Scan without custom headers, if the program permits it. |

---

## 14. Known limits

- **Unreachable target:** only JavaScript downloads mark a scan `partial` when the target stops answering. Other modules can still show zero results. If JavaScript downloads fail, check that the target still answers you.
- **Rate limit:** each tool gets the limit separately. Finding validation, and a CLI scan that runs beside the API, do not wait for other scans.
- **Program files:** a **Domain** scan reads only `programs/<target>.yaml`. A scan of `api.example.com` does not read `example.com.yaml`. A **URL** scan does.
- **Custom headers:** AutoRec cannot know which headers are secret, so each custom header turns off the tools in [10.3](#103-secret-handling). The list of excluded `nuclei` templates matches one template release. A new template can contact an outside service.
- **`wafw00f`:** with custom headers, some of its requests use the default Python `User-Agent`.
- **Domain grouping:** AutoRec uses a short list of two-part suffixes, such as `co.uk`. It can group two sites under a suffix that is not on the list, for example two `github.io` users.
- **Resolved status:** a finding whose evidence text changes between scans (for example a count in the evidence) shows as resolved and new at the same time. The Findings page reads all findings on each request; with a very large database it can be slow.
- **Client-side risks:** the checks are text patterns, not a JavaScript parser. They miss flows across statements and can flag safe code.
- **Burp extension:** the automated tests do not run it. Test it in Burp after you change it.

---

## 15. Changes from AutoRec v1

AutoRec v2 keeps the recon pipeline of v1. It corrects these problems:

| Problem in v1 | Correction in v2 |
|---|---|
| Command injection. Tools ran through a shell with the target in the command text. | Tools run with argument lists. The shell never reads the target. |
| The engine looped forever on a wrong or cyclic dependency. | The engine finds stalled modules and reports them. |
| Modules ran one at a time. | Independent modules run at the same time. |
| One failed module stopped the scan. | AutoRec skips only the modules that need the failed module. |
| A tool could hang forever. | Each module and each tool has a time limit. |
| Results from old scans mixed with new scans. | Each table and each query uses the scan ID. |
| Database calls stopped the event loop. | All database calls are asynchronous (`aiosqlite`). |
| JavaScript analysis downloaded only 3 files. | It downloads up to 200 files (you can change this), at the same time. |
| Findings were counted two times. | Each finding is stored one time for each scan. |
| The nuclei module could crash. | The module is correct and asynchronous. |
| Screenshot analysis found only `.jpeg` files. | It finds all usual image types. |
| The dashboard showed no live progress. | A WebSocket sends each module event to the dashboard. |


---

## License

MIT. See [LICENSE](LICENSE).
