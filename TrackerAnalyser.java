import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Passive tracking/IP-logger indicator checks.
 *
 * This class never resolves a hostname, opens a URL, follows redirects,
 * or contacts a third party. Matches are indicators, not proof of abuse.
 */
public class TrackerAnalyser {
    private final List<Finding> findings = new ArrayList<>();

    // Conservative, explicit list of commonly reported IP-logging services.
    // Keep this list reviewed and versioned; domains can change ownership.
    private static final Set<String> KNOWN_LOGGER_DOMAINS =
        new HashSet<>(Arrays.asList(
            "iplogger.org",
            "iplogger.com",
            "iplogger.ru",
            "2no.co",
            "grabify.link",
            "grabify.icu",
            "blasze.com",
            "ps3cfw.com"
        ));

    private static final Set<String> TRACKING_HOST_LABELS =
        new HashSet<>(Arrays.asList(
            "iplogger", "iplog", "grabify", "ip-grabber",
            "ipgrabber", "iptracker", "iptrack", "iploggers"
        ));

    private static final Set<String> SENSITIVE_PATH_WORDS =
        new HashSet<>(Arrays.asList(
            "grab", "logger", "iplogger", "capture", "collect"
        ));

    public void analyze(String rawUrl, String hostname) {
        findings.clear();
        if (rawUrl == null || hostname == null) return;

        String host = hostname.toLowerCase(Locale.ROOT);
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);

        String matchedDomain = matchingKnownDomain(host);
        if (matchedDomain != null) {
            findings.add(new Finding(
                "TRACKER_KNOWN_SERVICE", "TRACKING INTELLIGENCE", "MEDIUM",
                "Hostname matches locally configured IP-logging service indicator: " + matchedDomain,
                "The hostname matches an entry in LinkShield's local IP-logging-service indicator list.",
                "This is a local list match, not live verification. Domains can change ownership, be reused, or be compromised. A match does not establish what this particular URL will do.",
                "Do not open the link merely to investigate it. Verify the service through a trusted security source and treat the URL as potentially privacy-invasive.",
                3
            ));
        } else if (hasLoggerLabel(host)) {
            findings.add(new Finding(
                "TRACKER_HOSTNAME_PATTERN", "TRACKING INDICATOR", "MEDIUM",
                "Hostname contains a label associated with IP logging or tracking.",
                "A hostname label resembles terminology used by IP-logging or tracking services.",
                "This is a textual heuristic and can match legitimate services. It does not confirm that the host collects IP addresses.",
                "Check the registered domain and seek independent reputation evidence.",
                2
            ));
        }

        try {
            URI uri = new URI(rawUrl);
            String path = uri.getRawPath() == null ? "" :
                uri.getRawPath().toLowerCase(Locale.ROOT);
            String[] segments = path.split("/");
            List<String> matches = new ArrayList<>();
            for (String segment : segments) {
                String normalized = segment.replaceAll("[^a-z0-9_-]", "");
                if (SENSITIVE_PATH_WORDS.contains(normalized) && !matches.contains(normalized)) {
                    matches.add(normalized);
                }
            }
            if (!matches.isEmpty()) {
                findings.add(new Finding(
                    "TRACKER_PATH_PATTERN", "TRACKING INDICATOR", "LOW",
                    "Path contains tracking-related term(s): " + String.join(", ", matches),
                    "The URL path contains terminology sometimes used by tracking or collection endpoints.",
                    "Path words are weak indicators and are also common in legitimate applications. No request was made to the destination.",
                    "Treat this as a clue only; do not infer that the URL logs IP addresses from this pattern alone.",
                    1
                ));
            }
        } catch (Exception ignored) {
            // URL validity is handled by Urlparser.
        }
    }

    private String matchingKnownDomain(String host) {
        for (String domain : KNOWN_LOGGER_DOMAINS) {
            if (host.equals(domain) || host.endsWith("." + domain)) return domain;
        }
        return null;
    }

    private boolean hasLoggerLabel(String host) {
        for (String label : host.split("\\.")) {
            if (TRACKING_HOST_LABELS.contains(label)) return true;
        }
        return false;
    }

    public List<Finding> getFindings() {
        return new ArrayList<>(findings);
    }
}
