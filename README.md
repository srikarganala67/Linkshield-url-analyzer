# LinkShield

LinkShield is a passive URL-analysis tool that inspects a supplied HTTP or HTTPS URL using local Java rules and an offline Public Suffix List. It provides an explanation-focused web interface and a command-line interface for reviewing URL structure, hostname/domain data, IP address classes, percent encoding, configured keywords, ports, parameters, and redirects.

LinkShield does not open or contact the submitted destination. It does not use DNS resolution, threat-intelligence services, or external reputation feeds.

## Screenshots

![LinkShield landing page](screenshots/landing-desktop.png)

![LinkShield scanner workspace](screenshots/workspace-desktop-full.png)

<details>
<summary>More screenshots</summary>

![LinkShield landing page on mobile](screenshots/landing-mobile.png)

![LinkShield scanner workspace on mobile](screenshots/workspace-mobile-full.png)

</details>

## Features

- **Web workspace:** Submit a URL and receive a structured investigation report.
- **Command-line scanner:** Run the same analysis engine from the terminal.
- **Local-only analysis:** The destination is never opened or contacted.
- **Hostname and domain intelligence:** IDNA normalization, registered-domain extraction, subdomain detection, and PSL-based suffix matching.
- **IP address analysis:** DNS-free classification of IPv4, IPv6, loopback, private, link-local, unspecified, and IPv4-mapped addresses.
- **Legacy IPv4 support:** Recognizes conventional and legacy decimal, hexadecimal, and octal textual forms.
- **URL structure checks:** Authority/user information, ports, query parameters, duplicate parameters, and redirect-like parameters.
- **Explainable findings:** Each result includes evidence, limitations, confidence, and a recommendation.
- **Responsive interface:** Desktop and mobile layouts with a CSS fallback for unavailable WebGL.
- **Vendored Public Suffix List:** Domain-suffix decisions use a local snapshot, not a live lookup.

## Requirements

- JDK 11 or newer
- A modern web browser
- Port `8080` available locally

No Java dependencies or package manager are required.

## Quick Start

Run all commands from the repository root.

### Web interface

```bash
mkdir -p out
javac -d out *.java
java -cp out LinkShieldServer
```

Open [http://localhost:8080](http://localhost:8080).

Press `Ctrl+C` to stop the server.

### Command-line interface

```bash
mkdir -p out
javac -d out *.java
java -cp out Main
```

Enter a complete URL when prompted.

### Windows Command Prompt

```bat
if not exist out mkdir out
javac -d out *.java
java -cp out LinkShieldTests
java -cp out LinkShieldServer
```

Stop the server with `Ctrl+C`.

## Running Tests

```bash
mkdir -p out
javac -d out *.java
java -cp out LinkShieldTests
```

The test suite covers URL parsing, IPv4 and IPv6 classification, IDNA hostnames, underscored DNS labels, public-suffix exact/wildcard/exception/private rules, authority user information, ports, and escaped control characters.

## JSON API

The server exposes a local analysis endpoint:

```text
POST http://localhost:8080/api/scan
Content-Type: application/json
```

Example request:

```bash
curl -X POST http://localhost:8080/api/scan \
  -H "Host: localhost:8080" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/login?redirect=https%3A%2F%2Fexample.net"}'
```

Example response shape:

```json
{
  "url": "https://example.com/login?redirect=https%3A%2F%2Fexample.net",
  "hostname": "example.com",
  "score": 3,
  "assessment": {
    "label": "MULTIPLE INDICATORS DETECTED",
    "description": "This assessment reflects configured warning indicators..."
  },
  "domain": {
    "hostname": "example.com",
    "registeredDomain": "example.com",
    "publicSuffix": ".com",
    "subdomain": "None",
    "suffixKnown": true,
    "isIPAddress": false,
    "ipFamily": "NONE",
    "ipCategory": "NOT_IP",
    "canonicalAddress": "",
    "pslVersion": "..."
  },
  "structure": {
    "parameterCount": 1,
    "parameterNames": ["redirect"]
  },
  "findings": [
    {
      "ruleId": "KEYWORD_LOGIN",
      "severity": "LOW",
      "evidenceType": "TEXTUAL PATTERN MATCH",
      "confidence": "HIGH",
      "points": 1
    }
  ],
  "limitations": []
}
```

The API is restricted to `localhost` or `127.0.0.1`, only accepts JSON `POST` requests, and limits request bodies to 16 KB.

## How It Works

1. `Urlparser` validates the HTTP/HTTPS URL and parses the authority.
2. `AddressClassifier` normalizes hostnames and classifies IP literals without network access.
3. `DomainAnalyser` identifies public suffixes and registered domains using the vendored PSL.
4. `UrlAnalyser` runs transport, hostname, encoding, keyword, and length checks.
5. `StructureAnalyser` inspects ports, user information, query parameters, and redirect-like parameters.
6. `LinkShieldServer` serves the web interface and converts the findings to JSON.

The browser renders report values as text nodes and does not execute report content as HTML.

## Project Layout

```text
.
├── AddressClassifier.java       # IDNA, IPv4, and IPv6 normalization/classification
├── ConfidenceAnalyser.java      # Observation-confidence reporting
├── DomainAnalyser.java          # Registered-domain and subdomain analysis
├── EvidenceEngine.java          # Evidence classification
├── ExplanationEngine.java       # CLI finding presentation
├── Finding.java                 # Finding data model
├── LinkShieldServer.java        # HTTP server and JSON API
├── LinkShieldTests.java         # Local regression tests
├── Main.java                    # Interactive CLI
├── PublicSuffixList.java        # Offline PSL implementation
├── StructureAnalyser.java       # Authority, port, and query analysis
├── UrlAnalyser.java             # Main Java analysis engine
├── Urlparser.java               # HTTP/HTTPS URL and authority parsing
├── web/
│   ├── index.html               # Web interface
│   ├── style.css                # Responsive interface styles
│   ├── script.js                # API and report rendering
│   ├── hero3d.js                # Optional Three.js shield scene
│   └── public_suffix_list.dat   # Vendored Public Suffix List
└── screenshots/
```

## Public Suffix List

The bundled `web/public_suffix_list.dat` is the Mozilla Public Suffix List and is used entirely offline. It supports exact, wildcard, exception, private-domain, and implicit-default rules.

The snapshot is not automatically updated. LinkShield also includes the MPL-2.0 license in `web/licenses/MPL-2.0.txt`.

## Important Limitations

- LinkShield provides heuristic observations, not a definitive phishing or malware verdict.
- No warning indicators do **not** guarantee that a URL is safe.
- A warning indicator does not prove that the destination is malicious.
- The score and assessment describe configured local rules only.
- The PSL identifies suffix/registered-domain structure; it does not establish ownership or current control.
- A URL may contain legitimate login, account, redirect, or verification terms.
- The tool does not inspect page content, TLS certificates, redirects, DNS, reputation data, or live network state.

Use findings as a starting point for investigation and verify an unknown destination through trusted sources.
