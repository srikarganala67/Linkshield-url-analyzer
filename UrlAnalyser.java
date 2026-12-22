
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class UrlAnalyser {

    private final List<Finding> findings = new ArrayList<>();

    private int score = 0;

    private DomainAnalyser domainAnalyser;
    private StructureAnalyser structureAnalyser;
    private TrackerAnalyser trackerAnalyser;

    public void analyze(Urlparser url) {

        findings.clear();
        score = 0;
        domainAnalyser = null;
        structureAnalyser = null;
        trackerAnalyser = null;

        if (url == null || url.getHost() == null ||
                url.getHost().isEmpty()) {

            addFinding(
                "URL_001", "INPUT", "HIGH",
                "Invalid or empty URL supplied.",
                "The URL could not be analysed.",
                "No reliable URL components are available.",
                "Enter a complete HTTP or HTTPS URL.",
                0
            );

            return;
        }

        String original = url.getUrl();
        String hostname = url.getHost().toLowerCase(Locale.ROOT);
        String scheme = url.getScheme().toLowerCase(Locale.ROOT);

        // 1. TRANSPORT ANALYSIS

        if (scheme.equals("http")) {

            addFinding(
                "TRANSPORT_001", "TRANSPORT", "LOW",
                "Protocol detected: HTTP",
                "The URL uses HTTP instead of HTTPS. HTTP does not provide HTTPS transport encryption or its associated server authentication.",
                "HTTP usage alone does not prove that a website is fraudulent.",
                "Verify the website's identity and prefer its HTTPS address.",
                1
            );
        }

        // 2. IP ADDRESS ANALYSIS. Parsing is local and does not resolve names.
        AddressClassifier.AddressInfo address = AddressClassifier.classify(hostname);
        if (address.isAddress()) {
            String evidence;
            String explanation;
            String limitation;
            String recommendation;
            String severity = "INFO";
            int points = 0;

            switch (address.getCategory()) {
                case "LOOPBACK":
                    evidence = "Loopback " + address.getFamily() + " address detected: " + address.getCanonicalAddress();
                    explanation = "This address refers to the local device itself.";
                    limitation = "Loopback addresses are commonly used for local development and testing.";
                    recommendation = "Check whether a local-service address was intended.";
                    break;
                case "UNSPECIFIED":
                    evidence = "Unspecified " + address.getFamily() + " address detected: " + address.getCanonicalAddress();
                    explanation = "This is the all-zero unspecified address, not a particular host address.";
                    limitation = "The classification describes address notation only and does not establish how a client or network will handle it.";
                    recommendation = "Check whether the unspecified address was intended in this URL.";
                    break;
                case "PRIVATE":
                    evidence = "Private " + address.getFamily() + " address detected: " + address.getCanonicalAddress();
                    explanation = "The address belongs to a private-use address range.";
                    limitation = "Private-use addresses are commonly used on internal networks and are not evidence of malicious activity.";
                    recommendation = "Check whether an internal-network address was intended.";
                    break;
                case "LINK_LOCAL":
                    evidence = "Link-local " + address.getFamily() + " address detected: " + address.getCanonicalAddress();
                    explanation = "The address belongs to a link-local address range.";
                    limitation = "Link-local addresses are scoped to a local network segment; this classification does not inspect routing or reachability.";
                    recommendation = "Check whether a link-local address was intended.";
                    break;
                case "IPV4_MAPPED":
                    evidence = "IPv4-mapped IPv6 address detected: " + address.getCanonicalAddress();
                    explanation = "This IPv6 address embeds the IPv4 address " + address.getMappedIpv4() + ".";
                    limitation = "The embedded address is reported as address data only; no destination or network state was inspected.";
                    recommendation = "Review the embedded IPv4 address and confirm that mapped IPv6 notation was intended.";
                    break;
                default:
                    evidence = address.getFamily() + " address used directly as hostname: " + address.getCanonicalAddress();
                    explanation = "The URL uses an IP address instead of a domain name.";
                    limitation = "An IP address does not provide the same recognisable organisation identity as a familiar domain name.";
                    recommendation = "Verify the address and intended destination independently.";
                    severity = "MEDIUM";
                    points = 2;
                    break;
            }
            addFinding("HOSTNAME_001", "HOSTNAME", severity, evidence, explanation,
                    limitation, recommendation, points);
        }

        // 3. DOMAIN INTELLIGENCE

        domainAnalyser = new DomainAnalyser();
        domainAnalyser.analyze(hostname);

        List<String> markers =
            domainAnalyser.getEmbeddedDomainMarkers();

        if (markers != null && !markers.isEmpty()) {

            String markerText = String.join(", ", markers);

            String suffixStatus =
                domainAnalyser.isSuffixKnown()
                ? "The suffix is recognised by LinkShield's offline database."
                : "The suffix is not recognised by LinkShield's offline database, so the registered domain cannot be reliably determined.";

            addFinding(
                "HOSTNAME_002", "HOSTNAME", "MEDIUM",
                "Hostname: " + hostname +
                "\nDomain-like label(s) detected: " + markerText,
                "A domain-like label appears before the final hostname component. " + suffixStatus,
                "Domain-like labels can appear in legitimate subdomains. An unfamiliar hostname structure does not establish malicious activity.",
                "Inspect the complete hostname and independently establish which organisation controls the destination domain.",
                2
            );
        }

        // 4. URL ENCODING ANALYSIS

        DecodeResult decodedResult = decodePercentEncoding(original);

        String decoded = decodedResult.decodedText;

        if (decodedResult.hasValidEncoding) {

            addFinding(
                "ENCODING_001", "ENCODING", "LOW",
                "Percent-encoded sequences detected. Decoded inspection copy: " + decoded,
                "The URL contains percent-encoded characters. LinkShield decoded a separate inspection copy to make encoded text easier to examine.",
                "Percent encoding is a normal part of URL construction. It does not establish malicious intent.",
                "Review the decoded text when it contains unexpected or confusing content.",
                1
            );
        }

        if (decodedResult.hasMalformedEncoding) {

            addFinding(
                "ENCODING_002", "ENCODING", "LOW",
                "Malformed percent-encoding sequence detected.",
                "One or more percent signs were not followed by two valid hexadecimal characters.",
                "Malformed encoding can result from typing errors, broken links or unusual URL construction.",
                "Verify the original URL before attempting to use it.",
                1
            );
        }

        // 5. KEYWORD ANALYSIS

        checkKeyword(original, decoded, "login", "KEYWORD_LOGIN");

        checkKeyword(original, decoded, "verify", "KEYWORD_VERIFY");

        checkKeyword(original, decoded, "password", "KEYWORD_PASSWORD");

        checkKeyword(
            original, decoded,
            "account-suspended",
            "KEYWORD_ACCOUNT_SUSPENDED"
        );

        checkKeyword(original, decoded, "account", "KEYWORD_ACCOUNT");

        checkKeyword(original, decoded, "free-gift", "KEYWORD_FREE_GIFT");

        checkKeyword(original, decoded, "urgent", "KEYWORD_URGENT");

        // 6. URL LENGTH ANALYSIS

        if (original.length() > 150) {

            addFinding(
                "STRUCTURE_002", "STRUCTURE", "LOW",
                "URL length: " + original.length() + " characters.",
                "The URL is longer than 150 characters.",
                "Long URLs can be legitimate, especially when they contain tracking parameters or complex application data.",
                "Inspect the URL components and check whether the length is expected.",
                1
            );
        }

        // 7. HOSTNAME STRUCTURE ANALYSIS

        if (!address.isAddress()) {

            String[] labels = hostname.split("\\.");

            if (labels.length >= 5) {

                addFinding(
                    "STRUCTURE_001", "STRUCTURE", "LOW",
                    "Hostname contains " + labels.length + " labels.",
                    "The hostname contains an unusually large number of dot-separated labels.",
                    "Multiple subdomains can be legitimate, but complex hostnames may make it harder to identify the actual registered domain.",
                    "Inspect the registered domain and complete hostname carefully.",
                    1
                );
            }
        }

        // 8. ADVANCED URL STRUCTURE ANALYSIS

        structureAnalyser = new StructureAnalyser();

        structureAnalyser.analyze(original);

        for (Finding finding : structureAnalyser.getFindings()) {

            findings.add(finding);
            score += finding.getPoints();
        }

        // 9. PASSIVE TRACKING / IP-LOGGER INDICATORS

        trackerAnalyser = new TrackerAnalyser();
        trackerAnalyser.analyze(original, hostname);

        for (Finding finding : trackerAnalyser.getFindings()) {
            findings.add(finding);
            score += finding.getPoints();
        }
    }

    // KEYWORD DETECTION

    private void checkKeyword(
            String original,
            String decoded,
            String keyword,
            String ruleId) {

        String originalLower = original.toLowerCase(Locale.ROOT);
        String decodedLower = decoded.toLowerCase(Locale.ROOT);

        // Avoid duplicate account/account-suspended findings.

        if (keyword.equals("account") &&
            (originalLower.contains("account-suspended") ||
             decodedLower.contains("account-suspended"))) {

            return;
        }

        boolean inOriginal = originalLower.contains(keyword);
        boolean inDecoded = decodedLower.contains(keyword);

        if (!inOriginal && !inDecoded) {
            return;
        }

        String location;

        if (inOriginal && inDecoded) {
            location = "plain text or decoded text";
        } else if (inOriginal) {
            location = "plain text";
        } else {
            location = "decoded text";
        }

        addFinding(
            ruleId, "KEYWORD", "LOW",
            "Keyword detected: '" + keyword + "' in " + location + ".",
            "The URL contains the configured term '" + keyword +
            "'. This term can appear in legitimate web addresses as well as in deceptive links.",
            "A keyword match does not establish phishing, malicious intent or the identity of the website.",
            "Inspect the surrounding URL components and independently verify the destination organisation.",
            1
        );
    }

    // FINDING CREATION

    private void addFinding(
            String ruleId,
            String category,
            String severity,
            String evidence,
            String explanation,
            String limitations,
            String recommendation,
            int points) {

        Finding finding = new Finding(
            ruleId, category, severity,
            evidence, explanation, limitations,
            recommendation, points
        );

        findings.add(finding);
        score += points;
    }

    // PERCENT ENCODING DECODER

    private DecodeResult decodePercentEncoding(String input) {

        StringBuilder result = new StringBuilder();

        boolean hasValidEncoding = false;
        boolean hasMalformedEncoding = false;

        int i = 0;

        while (i < input.length()) {

            if (input.charAt(i) == '%') {

                if (i + 2 < input.length() &&
                    isHex(input.charAt(i + 1)) &&
                    isHex(input.charAt(i + 2))) {

                    ByteArrayOutputStream bytes =
                        new ByteArrayOutputStream();

                    while (i + 2 < input.length() &&
                           input.charAt(i) == '%' &&
                           isHex(input.charAt(i + 1)) &&
                           isHex(input.charAt(i + 2))) {

                        int value = Integer.parseInt(
                            input.substring(i + 1, i + 3), 16
                        );

                        bytes.write(value);
                        i += 3;
                        hasValidEncoding = true;
                    }

                    result.append(
                        new String(
                            bytes.toByteArray(),
                            StandardCharsets.UTF_8
                        )
                    );

                } else {

                    hasMalformedEncoding = true;
                    result.append(input.charAt(i));
                    i++;
                }

            } else {

                result.append(input.charAt(i));
                i++;
            }
        }

        return new DecodeResult(
            result.toString(),
            hasValidEncoding,
            hasMalformedEncoding
        );
    }

    private boolean isHex(char c) {

        return (c >= '0' && c <= '9') ||
               (c >= 'a' && c <= 'f') ||
               (c >= 'A' && c <= 'F');
    }

    private static class DecodeResult {

        String decodedText;
        boolean hasValidEncoding;
        boolean hasMalformedEncoding;

        DecodeResult(
                String decodedText,
                boolean hasValidEncoding,
                boolean hasMalformedEncoding) {

            this.decodedText = decodedText;
            this.hasValidEncoding = hasValidEncoding;
            this.hasMalformedEncoding = hasMalformedEncoding;
        }
    }

    // PUBLIC GETTERS

    public int getScore() {
        return score;
    }

    public List<Finding> getFindings() {
        return new ArrayList<>(findings);
    }

    public DomainAnalyser getDomainAnalyser() {
        return domainAnalyser;
    }

    public StructureAnalyser getStructureAnalyser() {
        return structureAnalyser;
    }

    public TrackerAnalyser getTrackerAnalyser() {
        return trackerAnalyser;
    }

    // UPDATED ASSESSMENT

    public String getAssessment() {

        if (score == 0) {
            return "NO KNOWN INDICATORS DETECTED";
        }

        if (score <= 1) {
            return "MINOR INDICATORS DETECTED";
        }

        return "MULTIPLE INDICATORS DETECTED";
    }
}
