import java.net.URI;

public class Urlparser {
    private URI uri;
    private String host = "";
    private int port = -1;

    public boolean parse(String input) {
        uri = null;
        host = "";
        port = -1;
        if (input == null || input.trim().isEmpty()) return false;

        try {
            URI candidate = new URI(input.trim());
            String scheme = candidate.getScheme();
            if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) return false;

            String rawAuthority = candidate.getRawAuthority();
            if (rawAuthority == null || rawAuthority.isEmpty()) return false;
            HostPort parsed = parseAuthority(rawAuthority);
            if (parsed == null) return false;

            uri = candidate;
            host = parsed.host;
            port = parsed.port;
            return true;
        } catch (Exception e) {
            uri = null;
            host = "";
            port = -1;
            return false;
        }
    }

    /** Split userinfo, bracketed literals and the optional port without resolving a host. */
    private HostPort parseAuthority(String authority) {
        // Preserve all userinfo in the URI for structural analysis; it is not the host.
        int userInfoAt = authority.lastIndexOf('@');
        String hostAndPort = userInfoAt >= 0 ? authority.substring(userInfoAt + 1) : authority;
        if (hostAndPort.isEmpty()) return null;

        String rawHost;
        String rawPort = null;
        if (hostAndPort.charAt(0) == '[') {
            int close = hostAndPort.indexOf(']');
            if (close < 0) return null;
            rawHost = hostAndPort.substring(0, close + 1);
            String tail = hostAndPort.substring(close + 1);
            if (!tail.isEmpty()) {
                if (tail.charAt(0) != ':' || tail.length() == 1) return null;
                rawPort = tail.substring(1);
            }
            AddressClassifier.AddressInfo info = AddressClassifier.classify(rawHost);
            if (!info.isAddress() || !"IPv6".equals(info.getFamily())) return null;
        } else {
            int firstColon = hostAndPort.indexOf(':');
            if (firstColon >= 0) {
                if (hostAndPort.indexOf(':', firstColon + 1) >= 0 || firstColon == 0 || firstColon == hostAndPort.length() - 1) return null;
                rawHost = hostAndPort.substring(0, firstColon);
                rawPort = hostAndPort.substring(firstColon + 1);
            } else {
                rawHost = hostAndPort;
            }
        }

        int parsedPort = -1;
        if (rawPort != null) {
            if (rawPort.isEmpty()) return null;
            for (int i = 0; i < rawPort.length(); i++) {
                char c = rawPort.charAt(i);
                if (c < '0' || c > '9') return null;
            }
            try {
                parsedPort = Integer.parseInt(rawPort);
            } catch (NumberFormatException e) {
                return null;
            }
            if (parsedPort < 1 || parsedPort > 65535) return null;
        }

        String normalizedHost = AddressClassifier.normalizeHostname(rawHost);
        if (normalizedHost == null || normalizedHost.isEmpty()) return null;
        return new HostPort(normalizedHost, parsedPort);
    }

    private static final class HostPort {
        private final String host;
        private final int port;
        private HostPort(String host, int port) { this.host = host; this.port = port; }
    }

    public String getHost() {
        return uri == null ? "" : host;
    }

    public String getScheme() {
        return uri == null ? "" : uri.getScheme();
    }

    public String getPath() {
        if (uri == null || uri.getPath() == null) return "";
        return uri.getPath();
    }

    public String getUrl() {
        return uri == null ? "" : uri.toString();
    }

    public String getAuthority() {
        return uri == null ? "" : uri.getRawAuthority();
    }

    public int getPort() {
        return uri == null ? -1 : port;
    }
}
