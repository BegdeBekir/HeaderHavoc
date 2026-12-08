<div align="center">

# HeaderHavoc

**CORS misconfiguration and Host-header injection scanner (password-reset poisoning, cache poisoning, routing SSRF).**

[![build](https://github.com/BegdeBekir/HeaderHavoc/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/HeaderHavoc/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/HeaderHavoc?label=release&color=orange)](https://github.com/BegdeBekir/HeaderHavoc/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

HeaderHavoc tests two of the most common header-trust bugs in one extension: **CORS** policies that trust attacker
origins, and **Host header injection** where the application builds links, redirects or cache entries from attacker-controlled
`Host` / `X-Forwarded-Host` headers.

## Features

- **CORS probes**: arbitrary origin, `null`, prefix / suffix matches, subdomain, HTTP downgrade, special-character bypass — each evaluated for `Access-Control-Allow-Origin` reflection **and** `Allow-Credentials`.
- **Trusted-origin aware**: the request's own `Origin` / `Referer` (e.g. the SPA front-end `app.example.com` calling `api.example.com`) gets its own prefix / suffix / subdomain / HTTP probes, catching allow-lists that only trust the front-end.
- **Risk rating**: reflection + credentials = High, `null` + credentials = High, without credentials = Low/Info.
- **Host header probes** (9): arbitrary `Host`, `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `Forwarded`, port injection, absolute-URL request line, duplicate `Host`.
- Detects the canary in **Location, links, scripts, meta tags** and marks **cacheable** responses (cache poisoning potential) and **password-reset-like** endpoints.
- Cache buster (`hhcb`) on every probe so testing never poisons real users.
- Passive CORS check + active checks + context menu.
- **CORS proof of concept** (new in 1.4): every High / Medium CORS issue contains a ready-to-host HTML page that reads the response with the victim's cookies (`fetch` with `credentials: 'include'`; the `null` origin uses a sandboxed iframe). **CORS PoC…** in the tab writes one page per finding. Target values are embedded as escaped JavaScript strings.
- **Routing-based SSRF** (new in 1.2): sends Collaborator payloads in the Host header, an absolute request URL, `X-Forwarded-Host` and a duplicate Host header, then polls Collaborator — HTTP interactions are reported as **Routing-based SSRF (High)**, DNS-only as external service interaction. Runs per host in the active scanner.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

Host Header Inchecktion and passive header analysers cover parts of this. HeaderHavoc combines active checks for the two most common header-trust bugs:

- **CORS**: arbitrary, `null`, prefix / suffix, subdomain, downgrade and special-character origins — judged with the application's own trusted origin, with credential-aware risk rating.
- **Host header attacks**: 9 override headers, password-reset style reflection and **routing-based SSRF** with Burp Collaborator.
- **Ready-to-host CORS proof-of-concept pages** for every exploitable CORS finding.

## How it works

CORS: each crafted `Origin` is sent and the response headers are evaluated. Host: a random canary domain is placed in
each header variant; the response body and headers are searched for it and the context is reported.

## Installation

### Prebuilt JAR (recommended)

1. Download **`HeaderHavoc.jar`** from the [latest release](https://github.com/BegdeBekir/HeaderHavoc/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **HeaderHavoc** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

Right-click a request → **HeaderHavoc: run all tests** / **test CORS** / **test Host header injection**, or run an active scan. For CORS findings, click **CORS PoC…** to save proof-of-concept pages.

## Settings

No settings required.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| CORS allows a cross-origin site with credentials | High |
| CORS trusts the null origin with credentials | High |
| CORS misconfiguration: *probe* | Low–Info |
| Host header injection via *header* (cacheable / reset-like flagged) | Medium–High |
| Routing-based SSRF via … / External service interaction via … | High / Medium |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| HeaderHavoc tab and context-menu actions | ✅ | ✅ |
| Passive scan check (CORS policy review) | ✅ | — |
| Active scan check (CORS, Host header and routing-based SSRF probes) | ✅ | — |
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
compiles, runs the self-tests and writes `build/HeaderHavoc.jar`.

```bash
git clone https://github.com/BegdeBekir/HeaderHavoc.git
cd HeaderHavoc
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/HeaderHavoc.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.headerhavoc` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/HeaderHavoc/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/headerhavoc/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| **HeaderHavoc** (this one) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
