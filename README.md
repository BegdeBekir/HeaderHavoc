<div align="center">

# ResetPoison

**Proves password-reset link poisoning end-to-end: the emailed link must reach your own Burp Collaborator host, not just reflect a header.**

[![build](https://github.com/BegdeBekir/ResetPoison/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ResetPoison/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ResetPoison?label=release&color=orange)](https://github.com/BegdeBekir/ResetPoison/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ResetPoison tests one thing: does the application build the link in a **password-reset** (or invite,
magic-link, email-verification) email from a **client-controlled host value**? It replays the reset request for a
**test account you own** once per host input (Host, X-Forwarded-Host and the other forwarded-host headers, the
absolute-URI request line), each carrying its **own Burp Collaborator host**. When the delivered email's link points
at that host, opening it (or a mail scanner prefetching it) produces a Collaborator interaction, and that interaction
proves which input the application trusted. A host that is merely reflected in the HTTP response is reported
separately and is not treated as a vulnerability.

## Features

- **Proof by out-of-band interaction**: a finding is reported only when Collaborator sees the host that was injected through one specific input, i.e. the emailed link really pointed at the tester's host.
- **One Collaborator host per input**, sent one at a time, so the finding is attributed to the exact header or request-line form that the application trusted.
- **Control replay first**: the unchanged request must reproduce the captured success response; if it does not (single-use CSRF token, rate limit, captcha) the run stops as **UNVERIFIABLE** before any variant is sent.
- **Clear verdicts**: CONFIRMED, REFLECTED-ONLY (host echoed in the response, no interaction), NO EFFECT, REJECTED (non-success status), NOT SENT (cap reached).
- **Email-friendly safety**: explicit context-menu action only, an "this is my own test account" confirmation, the account identifier is never changed, delay between variants (default 5 s), a hard cap of variants per run, one request per variant (no retries that would send duplicate emails), runs queued one at a time, Stop button.
- Configurable inputs (any header name, `Host`, `absolute-uri`, `absolute-uri+host`), Collaborator poll window, in-scope only.
- Results table with the captured request, control and variant evidence, one High/Firm Burp issue per confirmed input, HTML / Markdown report export, results saved in the project.

## Compared with similar extensions

Generic host-header checks (Burp Scanner's host header injection checks, Param Miner's header guessing and similar extensions) send a modified Host or forwarded-host header to arbitrary requests and report **reflection** or **cache / routing effects**. None of them drives a password-reset flow and proves that the **emailed link** used the injected host. ResetPoison does only that:

- It reports a vulnerability only on an **out-of-band interaction** with a Collaborator host that was injected through **one specific input**, so a header that is merely echoed in the page is shown as REFLECTED-ONLY, not as a finding.
- It runs a **control replay** first and stops as UNVERIFIABLE when the flow cannot be replayed (single-use tokens, rate limits).
- It is built for a flow that **sends real emails**: explicit action only, own-account confirmation, unchanged account identifier, delay, per-run cap, no retries.

## How it works

1. **Control**: the captured reset request is replayed unchanged; it must return the same success response.
2. **Variants**: for each host input, one request carrying a fresh Collaborator host in that input only. Body, cookies
   and the account identifier stay exactly as captured. A delay separates the requests, and a cap limits them.
3. **Poll**: Collaborator is polled during the run and for a configurable window after the last variant (it stops
   early when every variant has an interaction).
4. **Verdict per input**:

| Verdict | Meaning |
|---|---|
| **CONFIRMED** | Collaborator received an interaction for this input's host: the reset link was built from it. High issue. |
| **REFLECTED-ONLY** | The host appears in the HTTP response, but nothing contacted it. Not reported as an issue. |
| **NO EFFECT** | Success response, no reflection, no interaction within the window. |
| **REJECTED** | The variant got a non-success response, so no email is expected. |
| **UNVERIFIABLE** | The control replay did not reproduce the captured response; nothing else was sent. |
| **NOT SENT** | The per-run cap was reached or the run was stopped. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`ResetPoison.jar`** from the [latest release](https://github.com/BegdeBekir/ResetPoison/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ResetPoison** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Create (or use) a **test account you own** in the target application, with a mailbox you can read.
2. Request a password reset for it through the browser (proxied by Burp) so the reset request appears in Proxy history.
3. In the **ResetPoison** tab, tick **The account in the reset request is my own test account**; adjust the delay, cap and poll window if needed.
4. Right-click the reset request → **ResetPoison: test this reset request**.
5. Open each link in the test emails you receive within the poll window (raise the window if you open them by hand), or let the mail client / scanner fetch them. Red rows are CONFIRMED inputs; the Collaborator column shows the interaction type and time.

Burp Collaborator (Burp Suite Professional) is needed for proof. In Burp Community ResetPoison explains this and runs only the REFLECTED-ONLY detection.

## Settings

- **Host inputs to test**: one per line; any header name (sent with the Collaborator host as its value; `Forwarded` uses `host=`), `Host` (the Host header itself), `absolute-uri` (absolute request line with the Collaborator host, Host unchanged), `absolute-uri+host` (absolute request line with the real host, Host = Collaborator host). Order matters: the cap cuts from the end.
- **The account in the reset request is my own test account**: required for every run; not remembered between sessions.
- **Delay between requests (seconds)**: default 5.
- **Collaborator poll window after the last variant (seconds)**: default 60.
- **Maximum variants per run (emails)**: default 10.
- **Only test in-scope requests**, **Report CONFIRMED inputs as Burp issues**.

Collaborator and scanner issues need Burp Suite Professional; in Community only REFLECTED-ONLY detection runs.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Password reset link poisoning (High, Firm): the link in a reset / invite / verification email was built from a client-controlled host input, proven by a Burp Collaborator interaction for the host injected through that input.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ResetPoison tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/ResetPoison.jar`.

```bash
git clone https://github.com/BegdeBekir/ResetPoison.git
cd ResetPoison
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ResetPoison.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.resetpoison` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ResetPoison/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/resetpoison/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map the content behind a 401/403 and find children where access control is not enforced |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Map where an input resurfaces across the app: stored XSS and CSV injection sinks |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Find over-exposed and mass-assignable JSON object properties (OWASP API3:2023) |
| **ResetPoison** (this one) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit stored uploads: access control, predictable names, headers, EXIF, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
