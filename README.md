<<<<<<< HEAD
# LinkShield V2 — Stages 1 and 2

LinkShield remains a passive URL-analysis tool served by its built-in Java HTTP server. The existing `POST /api/scan` route and request format are retained; existing report properties and Java protections remain, with additive domain-classification fields. Scans are local-only: the submitted URL is not opened, resolved, or sent to threat-intelligence services.

## Stage 1

The same-page experience now starts with a full-screen black/red landing screen and transitions into the retained scanner workspace. The report remains text-node rendered (`textContent`/text nodes). An original Three.js scene uses a custom metallic shield, two linked rings, red rim lighting, orbit rings and subtle particles. Three.js is pinned to cdnjs `0.160.0`; reduced-motion, mobile sizing, visibility pausing and a CSS fallback are included.

## Stage 2

`AddressClassifier.java` is the shared, DNS-free parser/classifier used by URL parsing, domain analysis and URL findings. IPv4 accepts conventional dotted decimal and legacy 1–4 component decimal, hexadecimal (`0x`) and octal (leading zero) forms, then canonicalizes them to dotted decimal before classification. IPv6 is parsed locally and classified as loopback, unspecified, private-use ULA, link-local, IPv4-mapped, or other. IPv4-mapped IPv6 results also expose the embedded IPv4 value. No address parsing path performs DNS or network access.

Hostnames are normalized to lowercase ASCII A-labels using Java IDN conversion with STD3 validation. ASCII underscore labels are accepted when their characters and lengths meet the parser’s hostname rules; malformed labels, unsafe delimiters, and numeric-ending malformed IPv4 candidates are rejected. The original URL string remains available for URL-structure findings.

`web/public_suffix_list.dat` is the official Public Suffix List, including its ICANN and PRIVATE sections. The vendored copy retains the upstream header and is versioned `2026-12-21_22-43-41_UTC` (upstream commit `d729554e29b6cf14f822b83daea8bcfd79b81df3`), retrieved from `https://publicsuffix.org/list/public_suffix_list.dat` on 2026-12-22. Its license is the Mozilla Public License 2.0 (MPL-2.0); the complete license text is included at `web/licenses/MPL-2.0.txt`. `PublicSuffixList.java` loads this local snapshot only and applies exact, wildcard and exception rules, plus the PSL implicit default rule. The snapshot is not auto-updated and does not imply live domain inspection.

The existing report now includes address family, address category, canonical address and PSL snapshot version in the `domain` object; existing API properties are retained. The workspace displays address classification and snapshot version. User-information URLs containing one or more `@` characters continue to be parsed, analysed and flagged rather than rejected.

## Changed files

- `AddressClassifier.java` — shared IP parsing/classification and hostname/IDN normalization.
- `PublicSuffixList.java`, `web/public_suffix_list.dat`, `web/licenses/MPL-2.0.txt` — offline PSL matching, official snapshot and license.
- `Urlparser.java`, `DomainAnalyser.java`, `UrlAnalyser.java`, `LinkShieldServer.java` — parsing, shared classification, domain analysis, findings and additive report fields.
- `LinkShieldTests.java`, `StructureAnalyser.java` — regression tests and authority/port analysis fixes.
- `web/index.html`, `web/script.js`, `web/style.css`, `web/hero3d.js` — Stage 1 UI and Stage 2 report fields.
- `screenshots/` — desktop and mobile captures for landing and full scanner/report screens.
- `README.md` — implementation notes, PSL provenance, test record and run instructions.

## Verification run

The baseline Stage 1 test run passed all 7 supplied tests. The final Stage 2 `javac -d out *.java` build succeeded and `java -cp out LinkShieldTests` passed all 53 tests (0 failures), covering IPv4 decimal/hex/octal variants and invalid numeric hosts, IPv6 categories, mapped-address canonicalization, PSL exact/private/wildcard/exception/default behavior, underscore/IDN hostnames, authority userinfo and explicit ports. The same 53 tests also passed when launched from `/tmp`, verifying PSL lookup from the compiled-class location. `node --check web/script.js` and `node --check web/hero3d.js` passed. Local HTTP checks passed for legacy IPv4, mapped IPv6, IDN/underscore and multiple-`@` userinfo inputs; invalid Host and Content-Type requests returned 403 and an oversized request returned 413. The refreshed ZIP is verified with `unzip -t` and excludes compiled `.class` files.

The previous Stage 1 browser checks also passed: desktop/mobile Chromium rendering, actual WebGL initialization, local `@`-userinfo analysis, text-only clipboard behavior, screen navigation, and CSS fallback operation with the CDN/WebGL disabled.

## Not run

Native Windows CMD execution, a cross-browser matrix and an assistive-technology audit were not available/performed. Launch the built-in server from the extracted project directory so its `web/` static files resolve correctly; the PSL loader itself resolves the vendored file relative to either the working directory or compiled classes. No scanned destination was contacted during these checks.

## Windows CMD: compile, test and run

Run these commands from the extracted project directory in Command Prompt, with a JDK installed and `javac` on `PATH`:

```bat
if not exist out mkdir out
javac -d out *.java
java -cp out LinkShieldTests
java -cp out LinkShieldServer
```

Then open `http://localhost:8080`. Stop the server with `Ctrl+C`. Keep the `web/` folder beside the Java sources; it contains the UI and vendored offline PSL snapshot.
=======
# Linkshield-url-analyzer
>>>>>>> 97dc02f47148ff9ced1e5d58d64c5dec2a033cf3
