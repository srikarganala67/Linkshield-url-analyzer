
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;

public class StructureAnalyser {

    private final List<Finding> findings = new ArrayList<>();

    private String scheme = "";
    private String hostname = "";
    private String path = "/";
    private String fragment = "";

    private int port = -1;
    private int parameterCount = 0;

    private final List<String> parameterNames = new ArrayList<>();

    public void analyze(String input) {

        findings.clear();
        parameterNames.clear();

        scheme = "";
        hostname = "";
        path = "/";
        fragment = "";
        port = -1;
        parameterCount = 0;

        if (input == null || input.trim().isEmpty()) {
            return;
        }

        try {

            URI uri = new URI(input);

            scheme = uri.getScheme() == null
                    ? ""
                    : uri.getScheme();

            Urlparser parsedUrl = new Urlparser();
            if (parsedUrl.parse(input)) {
                hostname = parsedUrl.getHost();
                port = parsedUrl.getPort();
            } else {
                hostname = uri.getHost() == null ? "Unavailable" : uri.getHost();
                port = uri.getPort();
            }

            path = uri.getRawPath() == null ||
                   uri.getRawPath().isEmpty()
                    ? "/"
                    : uri.getRawPath();

            fragment = uri.getRawFragment() == null
                    ? ""
                    : uri.getRawFragment();

            analyzeAuthority(uri);
            analyzePort();
            analyzeQuery(uri);

        } catch (Exception e) {

            System.out.println(
                "Unable to perform URL structure analysis."
            );
        }
    }

    // 1. AUTHORITY ANALYSIS

    private void analyzeAuthority(URI uri) {

        String rawAuthority = uri.getRawAuthority();
        if (rawAuthority != null && rawAuthority.indexOf('@') >= 0) {

            addFinding(
                "STRUCTURE_AUTHORITY_001",
                "STRUCTURE",
                "MEDIUM",
                "User information is present in the URL authority.",
                "The authority contains user information before the hostname.",
                "This can make a URL harder to interpret, but does not prove deception.",
                "Inspect the actual hostname carefully.",
                2
            );
        }
    }

    // 2. PORT ANALYSIS

    private void analyzePort() {

        if (port == -1) {
            return;
        }

        int defaultPort = scheme.equalsIgnoreCase("https")
                ? 443
                : 80;

        if (port == defaultPort) {
            return;
        }

        if (port == 8080 || port == 8443) {

            addFinding(
                "STRUCTURE_PORT_001",
                "STRUCTURE",
                "INFO",
                "Explicit alternative port detected: " + port,
                "The URL uses a commonly encountered alternative web-service port.",
                "Alternative ports are legitimate in many applications.",
                "Check whether this port is expected.",
                0
            );

        } else {

            addFinding(
                "STRUCTURE_PORT_001",
                "STRUCTURE",
                "LOW",
                "Non-default port detected: " + port,
                "The URL uses a port different from the standard port for its scheme.",
                "Custom ports are used by legitimate services too.",
                "Verify whether the destination is expected to use this port.",
                1
            );
        }
    }

    // 3. QUERY ANALYSIS

    private void analyzeQuery(URI uri) {

        String query = uri.getRawQuery();

        if (query == null || query.isEmpty()) {
            return;
        }

        String[] parameters = query.split("&", -1);

        Map<String, Integer> occurrences = new HashMap<>();

        List<String> redirectParameters = new ArrayList<>();

        for (String parameter : parameters) {

            if (parameter.isEmpty()) {
                continue;
            }

            int separator = parameter.indexOf('=');

            String rawName = separator >= 0
                    ? parameter.substring(0, separator)
                    : parameter;

            String name;

            try {

                name = URLDecoder.decode(
                    rawName,
                    StandardCharsets.UTF_8.name()
                );

            } catch (Exception e) {

                name = rawName;
            }

            name = name.toLowerCase(Locale.ROOT);

            if (name.isEmpty()) {
                continue;
            }

            parameterCount++;
            parameterNames.add(name);

            occurrences.put(
                name,
                occurrences.getOrDefault(name, 0) + 1
            );

            if (isRedirectParameter(name) &&
                !redirectParameters.contains(name)) {

                redirectParameters.add(name);
            }
        }

        // Detect duplicate parameter names

        List<String> repeated = new ArrayList<>();

        for (Map.Entry<String, Integer> entry :
                occurrences.entrySet()) {

            if (entry.getValue() > 1) {
                repeated.add(entry.getKey());
            }
        }

        if (!repeated.isEmpty()) {

            addFinding(
                "STRUCTURE_QUERY_001",
                "STRUCTURE",
                "LOW",
                "Repeated parameter names: " +
                String.join(", ", repeated),
                "One or more query parameter names appear multiple times.",
                "Repeated parameters can be legitimate. Applications may interpret them differently.",
                "Inspect the repeated parameters and their intended purpose.",
                1
            );
        }

        // Detect redirect-related parameter names

        if (!redirectParameters.isEmpty()) {

            addFinding(
                "STRUCTURE_QUERY_002",
                "STRUCTURE",
                "LOW",
                "Redirect-related parameters detected: " +
                String.join(", ", redirectParameters),
                "The query contains names commonly associated with navigation or redirect destinations.",
                "These parameters can be legitimate and do not prove an unsafe redirect.",
                "Independently verify any destination specified by these parameters.",
                1
            );
        }
    }

    private boolean isRedirectParameter(String name) {

        return name.equals("redirect") ||
               name.equals("redirect_url") ||
               name.equals("return") ||
               name.equals("return_url") ||
               name.equals("next") ||
               name.equals("continue") ||
               name.equals("destination") ||
               name.equals("target") ||
               name.equals("url");
    }

    // 4. FINDING CREATION

    private void addFinding(
            String ruleId,
            String category,
            String severity,
            String evidence,
            String explanation,
            String limitations,
            String recommendation,
            int points) {

        findings.add(
            new Finding(
                ruleId,
                category,
                severity,
                evidence,
                explanation,
                limitations,
                recommendation,
                points
            )
        );
    }

    // 5. DISPLAY STRUCTURE REPORT

    public void displayReport() {

        System.out.println();
        System.out.println("========== URL STRUCTURE ANALYSIS ==========");

        System.out.println("Scheme: " + scheme);
        System.out.println("Hostname: " + hostname);

        System.out.println(
            "Port: " +
            (port == -1 ? "Default / Not specified" : port)
        );

        System.out.println("Path: " + path);

        System.out.println(
            "Query parameter count: " + parameterCount
        );

        System.out.println(
            "Parameter names: " +
            (parameterNames.isEmpty()
                ? "None"
                : String.join(", ", parameterNames))
        );

        System.out.println("Query values: Hidden");
        System.out.println(
            "Fragment present: " +
            (!fragment.isEmpty() ? "YES" : "NO")
        );

        System.out.println("Fragment content: Hidden");

        System.out.println("--------------------------------------------");

        if (findings.isEmpty()) {

            System.out.println(
                "No configured structural warning indicators detected."
            );

        } else {

            System.out.println(
                "Structural findings: " + findings.size()
            );
        }

        System.out.println("============================================");
    }

    // 6. GETTERS

    public List<Finding> getFindings() {
        return new ArrayList<>(findings);
    }

    public int getParameterCount() {
        return parameterCount;
    }

    public List<String> getParameterNames() {
        return new ArrayList<>(parameterNames);
    }
}
