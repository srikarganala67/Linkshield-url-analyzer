# LinkShield

LinkShield is a passive, explainable URL-analysis tool with a Java analysis engine and responsive browser interface. It inspects a supplied HTTP or HTTPS URL using local rules and a vendored Public Suffix List.

The destination is never opened or contacted. LinkShield does not perform DNS resolution, follow redirects, execute page content, or query threat-intelligence or reputation services.

## Screenshots

![LinkShield landing page](screenshots/landing-desktop.png)

![LinkShield scanner workspace](screenshots/workspace-desktop-full.png)

<details>
<summary>More screenshots</summary>

![LinkShield landing page on mobile](screenshots/landing-mobile.png)

![LinkShield scanner workspace on mobile](screenshots/workspace-mobile-full.png)

</details>

## Passive Tracking Indicators

LinkShield adds **passive tracking/IP-logger indicators**:

- Matches hostnames against a conservative local list of commonly reported IP-logging services.
- Detects hostname labels associated with IP logging or tracking.
- Detects tracking-related words in URL paths.
- Never resolves, requests, opens, or executes the destination.

These findings are weak heuristic indicators. Domains can change ownership, and known-service matches do not reveal what a particular URL will do.

## Core Features

- HTTP/HTTPS web workspace and interactive Java CLI.
- DNS-free IPv4 and IPv6 parsing and classification.
- Standard and legacy IPv4 notation recognition.
- IPv6 loopback, unspecified, private ULA, link-local, and IPv4-mapped classification.
- Lowercase ASCII and IDNA hostname normalization.
- Official vendored Public Suffix List with exact, wildcard, exception, private-domain, and implicit-default matching.
- Authority, user information, port, query parameter, duplicate parameter, and redirect-like parameter analysis.
- Percent-encoding and malformed-encoding detection.
- Configured keyword checks.
- Explainable findings with evidence, confidence, limitations, and recommendations.
- Responsive desktop/mobile UI with a CSS fallback.

## Requirements

- JDK 11 or newer
- A modern web browser
- Port `8080` available locally

No Java dependencies or external package manager are required.

## Quick Start

Run from the repository root.

### Web interface

```bash
mkdir -p out
javac -d out *.java
java -cp out LinkShieldServer
```

Open [http://localhost:8080](http://localhost:8080), then press `Ctrl+C` to stop the server.

### Command-line interface

```bash
mkdir -p out
javac -d out *.java
java -cp out Main
```

### Windows Command Prompt

```bat
if not exist out mkdir out
javac -d out *.java
java -cp out LinkShieldTests
java -cp out LinkShieldServer
```

## Tests

```bash
mkdir -p out
javac -d out *.java
java -cp out LinkShieldTests
```

The suite covers URL validation, authority user information, IPv4/IPv6 classification, IDNA and underscore hostnames, public-suffix behavior, control-character escaping, and passive tracker indicators.

## JSON API

Send a JSON `POST` request to:

```text
http://localhost:8080/api/scan
```

```bash
curl -X POST http://localhost:8080/api/scan \
  -H "Host: localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://iplogger.org/example"}'
```

Example assessment fields:

```json
{
  "assessment": {
    "label": "MULTIPLE INDICATORS DETECTED",
    "status": "INDICATORS_FOUND",
    "description": "This assessment reflects configured warning indicators..."
  },
  "score": 3
}
```

The API accepts only local `localhost` or `127.0.0.1` hosts, JSON `POST` requests, and bodies up to 16 KB.

## Project Layout

```text
.
├── AddressClassifier.java       # IP and hostname normalization/classification
├── PublicSuffixList.java        # Offline PSL implementation
├── TrackerAnalyser.java         # Passive tracking indicators
├── DomainAnalyser.java          # Registered-domain and subdomain analysis
├── UrlAnalyser.java             # Main analysis engine
├── Urlparser.java               # HTTP/HTTPS URL parsing
├── StructureAnalyser.java       # Authority, port, and query analysis
├── LinkShieldServer.java        # Web server and JSON API
├── LinkShieldTests.java         # Regression tests
├── Main.java                    # Interactive CLI
├── web/
│   ├── index.html
│   ├── script.js
│   ├── style.css
│   ├── hero3d.js
│   └── public_suffix_list.dat
└── screenshots/
```

## Public Suffix List

`web/public_suffix_list.dat` contains the vendored Public Suffix List used completely offline. The snapshot is not auto-updated. MPL-2.0 licensing is included at `web/licenses/MPL-2.0.txt`.

## Limitations

- Findings describe local URL properties and heuristics, not confirmed malicious behavior.
- Live threat intelligence, DNS, TLS, redirects, reputation, and page content are not checked.
- A zero indicator count does not guarantee safety.
- Tracking/path keywords are weak signals and can occur on legitimate pages.
- A known IP-logger domain match does not prove that a particular URL collects an IP address.
- Verify unknown destinations through trusted sources.
