import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class DomainAnalyser {
    private String hostname;
    private String publicSuffix;
    private String registeredDomain;
    private String subdomain;
    private String addressFamily;
    private String addressCategory;
    private String canonicalAddress;
    private boolean suffixKnown;
    private boolean ipAddress;
    private List<String> embeddedDomainMarkers;

    public DomainAnalyser() {
        embeddedDomainMarkers = new ArrayList<>();
        hostname = "";
        resetDomainFields();
        addressFamily = "NONE";
        addressCategory = "NOT_IP";
        canonicalAddress = "";
        ipAddress = false;
    }

    public void analyze(String inputHostname) {
        String raw = inputHostname == null ? "" : inputHostname.trim();
        String normalized = AddressClassifier.normalizeHostname(raw);
        hostname = normalized == null ? raw.toLowerCase(Locale.ROOT) : normalized;
        resetDomainFields();
        embeddedDomainMarkers.clear();

        AddressClassifier.AddressInfo address = AddressClassifier.classify(hostname);
        ipAddress = address.isAddress();
        addressFamily = address.getFamily();
        addressCategory = address.getCategory();
        canonicalAddress = address.getCanonicalAddress();
        if (ipAddress) return;

        String dnsName = AddressClassifier.normalizeDnsName(hostname);
        if (dnsName == null) return;
        hostname = dnsName;
        String[] labels = dnsName.split("\\.");
        if (labels.length == 0) return;

        PublicSuffixList.Result suffix = PublicSuffixList.getDefault().lookup(dnsName);
        publicSuffix = suffix.getPublicSuffix();
        suffixKnown = suffix.isKnown();
        int suffixLabels = suffix.getSuffixLabelCount();
        int registeredIndex = labels.length - suffixLabels - 1;
        if (registeredIndex >= 0) {
            registeredDomain = join(labels, registeredIndex, labels.length);
            if (registeredIndex > 0) subdomain = join(labels, 0, registeredIndex);
            detectEmbeddedDomainMarkers(labels, registeredIndex);
        }
    }

    private void resetDomainFields() {
        publicSuffix = "Unknown";
        registeredDomain = "Unknown";
        subdomain = "None";
        suffixKnown = false;
    }

    private void detectEmbeddedDomainMarkers(String[] labels, int registeredIndex) {
        String[] markers = { "com", "net", "org", "gov", "edu", "co", "in", "ac" };
        for (int i = 0; i < registeredIndex; i++) {
            for (String marker : markers) {
                if (labels[i].equals(marker)) {
                    embeddedDomainMarkers.add("Domain-like label '" + marker + "' appears inside the subdomain.");
                }
            }
        }
    }

    private static String join(String[] labels, int start, int end) {
        StringBuilder out = new StringBuilder();
        for (int i = start; i < end; i++) {
            if (out.length() > 0) out.append('.');
            out.append(labels[i]);
        }
        return out.toString();
    }

    public String getHostname() { return hostname; }
    public String getPublicSuffix() { return publicSuffix; }
    public String getRegisteredDomain() { return registeredDomain; }
    public String getSubdomain() { return subdomain; }
    public boolean isSuffixKnown() { return suffixKnown; }
    public boolean isIPAddress() { return ipAddress; }
    public String getAddressFamily() { return addressFamily; }
    public String getAddressCategory() { return addressCategory; }
    public String getCanonicalAddress() { return canonicalAddress; }
    public String getPslVersion() { return PublicSuffixList.getDefault().getVersion(); }
    public List<String> getEmbeddedDomainMarkers() { return new ArrayList<>(embeddedDomainMarkers); }

    public void displayReport() {
        System.out.println();
        System.out.println("========== DOMAIN INTELLIGENCE ==========");
        System.out.println("Hostname: " + hostname);
        if (ipAddress) {
            System.out.println("IP address: " + addressFamily + " / " + addressCategory + " (" + canonicalAddress + ")");
            System.out.println("Registered domain: Not applicable");
        } else {
            System.out.println("Public suffix: " + publicSuffix);
            System.out.println("Registered domain: " + registeredDomain);
            System.out.println("Subdomain: " + subdomain);
            System.out.println("Suffix list version: " + getPslVersion());
            System.out.println("Suffix database match: " + (suffixKnown ? "YES" : "DEFAULT RULE"));
        }
        System.out.println("-----------------------------------------");
        if (embeddedDomainMarkers.isEmpty()) {
            System.out.println("No embedded domain-like labels detected.");
        } else {
            System.out.println("Domain structure observations:");
            for (String marker : embeddedDomainMarkers) System.out.println("- " + marker);
        }
        System.out.println("=========================================");
    }

    public static void main(String[] args) {
        DomainAnalyser analyser = new DomainAnalyser();
        String[] testHosts = {
            "google.com", "mail.google.com", "accounts.google.com",
            "google.com.attacker.example", "google-login.example.com",
            "example.co.uk", "example.co.in", "mail.google.co.uk"
        };
        for (String host : testHosts) {
            analyser.analyze(host);
            analyser.displayReport();
        }
    }
}
