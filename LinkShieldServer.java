
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class LinkShieldServer {

    private static final int PORT = 8080;
    private static final Path WEB_ROOT =
            Paths.get("web").toAbsolutePath().normalize();

    public static void main(String[] args) throws IOException {

        HttpServer server = HttpServer.create(
                new InetSocketAddress("127.0.0.1", PORT), 0);

        server.createContext("/api/scan", LinkShieldServer::handleScan);
        server.createContext("/", LinkShieldServer::serveWebsite);

        server.setExecutor(null);
        server.start();

        System.out.println("==================================");
        System.out.println("       LINKSHIELD SERVER");
        System.out.println("==================================");
        System.out.println("Website: http://localhost:" + PORT);
        System.out.println("API:     http://localhost:" + PORT + "/api/scan");
        System.out.println("Server is running...");
        System.out.println("Press Ctrl + C to stop.");
    }

    // Handles URL scan requests.
    private static void handleScan(HttpExchange exchange)
            throws IOException {

        if (!exchange.getRequestMethod().equalsIgnoreCase("POST")) {
            sendJson(exchange, 405,
                    "{\"error\":\"Only POST requests are allowed.\"}");
            return;
        }

        String host = exchange.getRequestHeaders().getFirst("Host");
        String type = exchange.getRequestHeaders().getFirst("Content-Type");
        if (host == null || !host.matches("(localhost|127\\.0\\.0\\.1):" + PORT)
                || type == null || !type.startsWith("application/json")) {
            sendJson(exchange, 403, "{\"error\":\"Request not allowed.\"}");
            return;
        }

        try {
            byte[] raw = exchange.getRequestBody().readNBytes(16385);
            if (raw.length > 16384) {
                sendJson(exchange, 413, "{\"error\":\"Request too large.\"}");
                return;
            }
            String body = new String(
                    raw,
                    StandardCharsets.UTF_8);

            String inputUrl = extractJsonString(body, "url");

            if (inputUrl == null || inputUrl.trim().isEmpty()) {
                sendJson(exchange, 400,
                        "{\"error\":\"Please provide a URL.\"}");
                return;
            }

            // Parse the URL using your existing parser.
            Urlparser parser = new Urlparser();

            if (!parser.parse(inputUrl)) {
                sendJson(exchange, 400,
                        "{\"error\":\"Invalid HTTP or HTTPS URL.\"}");
                return;
            }

            // Run the existing LinkShield analysis engine.
            UrlAnalyser analyser = new UrlAnalyser();
            analyser.analyze(parser);

            String report = buildReport(parser, analyser);

            sendJson(exchange, 200, report);

        } catch (Exception e) {
            e.printStackTrace();

            sendJson(exchange, 500,
                    "{\"error\":\"An internal scanning error occurred.\"}");
        }
    }

    // Converts the scanner results into JSON.
    private static String buildReport(
            Urlparser parser, UrlAnalyser analyser) {

        StringBuilder json = new StringBuilder();

        DomainAnalyser domain = analyser.getDomainAnalyser();
        StructureAnalyser structure = analyser.getStructureAnalyser();

        json.append("{");

        add(json, "url", parser.getUrl()).append(",");
        add(json, "hostname", parser.getHost()).append(",");
        add(json, "score", analyser.getScore()).append(",");

        json.append("\"assessment\":{");
        add(json, "label", analyser.getAssessment()).append(",");
        add(json, "status", analyser.getScore() > 0 ? "INDICATORS_FOUND" : "NO_KNOWN_INDICATORS").append(",");
        add(json, "description",
                "This assessment reflects configured warning indicators, "
                + "not a confirmed malicious or safe classification.");
        json.append("},");

        // Domain intelligence.
        json.append("\"domain\":{");

        if (domain != null) {
            add(json, "hostname", domain.getHostname()).append(",");
            add(json, "registeredDomain",
                    domain.getRegisteredDomain()).append(",");
            add(json, "publicSuffix",
                    domain.getPublicSuffix()).append(",");
            add(json, "subdomain", domain.getSubdomain()).append(",");
            add(json, "suffixKnown",
                    domain.isSuffixKnown()).append(",");
            add(json, "isIPAddress",
                    domain.isIPAddress()).append(",");
            add(json, "ipFamily", domain.getAddressFamily()).append(",");
            add(json, "ipCategory", domain.getAddressCategory()).append(",");
            add(json, "canonicalAddress", domain.getCanonicalAddress()).append(",");
            add(json, "pslVersion", domain.getPslVersion()).append(",");

            json.append("\"embeddedDomainMarkers\":")
                    .append(jsonArray(domain.getEmbeddedDomainMarkers()));
        }

        json.append("},");

        // URL structure.
        json.append("\"structure\":{");

        if (structure != null) {
            add(json, "parameterCount",
                    structure.getParameterCount()).append(",");
            json.append("\"parameterNames\":")
                    .append(jsonArray(structure.getParameterNames()));
        }

        json.append("},");

        // Individual findings.
        json.append("\"findings\":[");

        List<Finding> findings = analyser.getFindings();

        EvidenceEngine evidenceEngine = new EvidenceEngine();
        ConfidenceAnalyser confidenceAnalyser =
                new ConfidenceAnalyser();

        for (int i = 0; i < findings.size(); i++) {

            Finding finding = findings.get(i);

            if (i > 0) {
                json.append(",");
            }

            String evidenceType =
                    evidenceEngine.classify(finding);

            json.append("{");

            add(json, "ruleId", finding.getRuleId()).append(",");
            add(json, "title", finding.getCategory()).append(",");
            add(json, "category", finding.getCategory()).append(",");
            add(json, "severity", finding.getSeverity()).append(",");
            add(json, "evidence", finding.getEvidence()).append(",");
            add(json, "evidenceType", evidenceType).append(",");
            add(json, "evidenceDescription",
                    evidenceEngine.describe(evidenceType)).append(",");
            add(json, "confidence",
                    confidenceAnalyser.getConfidence(finding)).append(",");
            add(json, "confidenceExplanation",
                    confidenceAnalyser.getConfidenceExplanation(finding))
                    .append(",");
            add(json, "confidenceLimitation",
                    confidenceAnalyser.getConfidenceLimitation(finding))
                    .append(",");
            add(json, "explanation",
                    finding.getExplanation()).append(",");
            add(json, "limitations",
                    finding.getLimitations()).append(",");
            add(json, "recommendation",
                    finding.getRecommendation()).append(",");
            add(json, "points", finding.getPoints());

            json.append("}");
        }

        json.append("],");

        json.append("\"limitations\":[");
        json.append("\"Live threat intelligence has not been checked.\",");
        json.append("\"The destination website has not been opened.\",");
        json.append("\"Analysis uses local URL rules and a locally configured tracking-service indicator list.\",");
        json.append("\"A suspicious indicator does not prove malicious activity.\",");
        json.append("\"No warning indicators does not guarantee safety.\"");
        json.append("]");

        json.append("}");

        return json.toString();
    }

    // Serves index.html, CSS and JavaScript.
    private static void serveWebsite(HttpExchange exchange)
            throws IOException {

        if (!exchange.getRequestMethod().equalsIgnoreCase("GET")) {
            sendText(exchange, 405, "Method not allowed.");
            return;
        }

        String requestedPath = exchange.getRequestURI().getPath();

        if (requestedPath.equals("/")) {
            requestedPath = "/index.html";
        }

        Path file = WEB_ROOT.resolve(
                requestedPath.substring(1)).normalize();

        // Prevent requests outside the web folder.
        if (!file.startsWith(WEB_ROOT)
                || !Files.exists(file)
                || !Files.isRegularFile(file)) {

            sendText(exchange, 404, "Page not found.");
            return;
        }

        String contentType = getContentType(file);

        byte[] content = Files.readAllBytes(file);

        exchange.getResponseHeaders().set(
                "Content-Type", contentType);

        exchange.sendResponseHeaders(200, content.length);

        try (OutputStream output = exchange.getResponseBody()) {
            output.write(content);
        }
    }

    private static String getContentType(Path file) {

        String name = file.toString().toLowerCase();

        if (name.endsWith(".html")) return "text/html; charset=UTF-8";
        if (name.endsWith(".css")) return "text/css; charset=UTF-8";
        if (name.endsWith(".js")) return "application/javascript; charset=UTF-8";
        if (name.endsWith(".json")) return "application/json; charset=UTF-8";
        if (name.endsWith(".png")) return "image/png";
        if (name.endsWith(".jpg") || name.endsWith(".jpeg")) return "image/jpeg";
        if (name.endsWith(".svg")) return "image/svg+xml";

        return "application/octet-stream";
    }

    // Extracts a JSON string field, including escaped characters.
    private static String extractJsonString(String json, String key) {

        String search = "\"" + key + "\"";
        int position = json.indexOf(search);

        if (position < 0) return null;

        position = json.indexOf(':', position + search.length());

        if (position < 0) return null;

        position++;

        while (position < json.length()
                && Character.isWhitespace(json.charAt(position))) {
            position++;
        }

        if (position >= json.length() || json.charAt(position) != '"') {
            return null;
        }

        position++;

        StringBuilder result = new StringBuilder();
        boolean escaped = false;

        while (position < json.length()) {

            char c = json.charAt(position++);

            if (escaped) {
                switch (c) {
                    case '"': result.append('"'); break;
                    case '\\': result.append('\\'); break;
                    case '/': result.append('/'); break;
                    case 'b': result.append('\b'); break;
                    case 'f': result.append('\f'); break;
                    case 'n': result.append('\n'); break;
                    case 'r': result.append('\r'); break;
                    case 't': result.append('\t'); break;
                    case 'u':
                        if (position + 4 > json.length()) return null;
                        try {
                            result.append((char) Integer.parseInt(
                                    json.substring(position, position + 4), 16));
                            position += 4;
                        } catch (NumberFormatException e) {
                            return null;
                        }
                        break;
                    default:
                        return null;
                }

                escaped = false;

            } else if (c == '\\') {
                escaped = true;

            } else if (c == '"') {
                return result.toString();

            } else {
                result.append(c);
            }
        }

        return null;
    }

    // JSON field helpers.
    private static StringBuilder add(
            StringBuilder json, String key, String value) {

        return json.append("\"").append(escape(key))
                .append("\":\"").append(escape(value)).append("\"");
    }

    private static StringBuilder add(
            StringBuilder json, String key, int value) {

        return json.append("\"").append(escape(key))
                .append("\":").append(value);
    }

    private static StringBuilder add(
            StringBuilder json, String key, boolean value) {

        return json.append("\"").append(escape(key))
                .append("\":").append(value);
    }

    static String escape(String value) {
        if (value == null) return "";
        StringBuilder out = new StringBuilder();
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.toString();
    }

    private static String jsonArray(Collection<?> values) {

        StringBuilder result = new StringBuilder("[");
        int index = 0;

        if (values != null) {
            for (Object value : values) {
                if (index++ > 0) result.append(",");
                result.append("\"").append(escape(String.valueOf(value)))
                        .append("\"");
            }
        }

        return result.append("]").toString();
    }

    private static void sendJson(
            HttpExchange exchange, int status, String response)
            throws IOException {

        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);

        exchange.getResponseHeaders().set(
                "Content-Type", "application/json; charset=UTF-8");

        exchange.sendResponseHeaders(status, bytes.length);

        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private static void sendText(
            HttpExchange exchange, int status, String response)
            throws IOException {

        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);

        exchange.getResponseHeaders().set(
                "Content-Type", "text/plain; charset=UTF-8");

        exchange.sendResponseHeaders(status, bytes.length);

        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }
}
