public class LinkShieldTests {
    private static int failed = 0;

    public static void main(String[] args) {
        check("normal URL", parses("https://example.com"));
        check("plain text rejected", !parses("hello-world"));
        check("empty rejected", !parses(""));
        check("known IP logger domain flagged", has("https://iplogger.org/1", "TRACKER_KNOWN_SERVICE"));
        check("known logger subdomain flagged", has("https://sub.grabify.link/a", "TRACKER_KNOWN_SERVICE"));
        check("logger-like hostname label flagged", has("https://iplogger.example.test/a", "TRACKER_HOSTNAME_PATTERN"));
        check("logger path is weak indicator", has("https://example.com/track/collect", "TRACKER_PATH_PATTERN"));
        check("ordinary campaign parameter is not known logger", !has("https://example.com/?utm_source=newsletter", "TRACKER_KNOWN_SERVICE"));
        check("zero findings is not a safety verdict",
            assessment("https://example.com").equals("NO KNOWN INDICATORS DETECTED"));
        check("@ trick explained", has("https://paypal.com@evil.com/", "STRUCTURE_AUTHORITY_001"));
        check("multiple @ characters in userinfo are explained", has("http://a@b@evil.com/", "STRUCTURE_AUTHORITY_001"));
        check("userinfo with password and non-default port is analysed", has("https://alice:secret@example.com:8443/path", "STRUCTURE_PORT_001")
                && has("https://alice:secret@example.com:8443/path", "STRUCTURE_AUTHORITY_001"));
        check("non-default port on IDN host is analysed", has("https://bücher.de:8443/path", "STRUCTURE_PORT_001"));
        check("login keyword", has("http://example.com/login", "KEYWORD_LOGIN"));
        check("clean URL has no login", !has("https://example.com", "KEYWORD_LOGIN"));
        check("control characters escaped", LinkShieldServer.escape("\u0001").equals("\\u0001"));

        // IPv4 legacy and standard textual forms all converge through the shared classifier.
        check("dotted decimal IPv4", address("127.0.0.1", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("single decimal IPv4", address("2130706433", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("hexadecimal IPv4", address("0x7f000001", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("octal IPv4", address("0177.0.0.1", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("mixed-component IPv4", address("0x7f.1", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("hexadecimal dotted IPv4 components", address("0x7f.0x0.0x0.0x1", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("octal dotted IPv4 components", address("0177.00.00.01", "IPv4", "LOOPBACK", "127.0.0.1"));
        check("private IPv4 classification", category("192.168.1.2", "PRIVATE"));
        check("unspecified IPv4 classification", category("0.0.0.0", "UNSPECIFIED"));
        check("link-local IPv4 classification", category("169.254.2.3", "LINK_LOCAL"));
        check("out-of-range IPv4 is not classified", !AddressClassifier.classify("999.1.1.1").isAddress());
        check("invalid octal IPv4 is not classified", !AddressClassifier.classify("08.0.0.1").isAddress());
        check("out-of-range numeric IPv4 URL rejected", !parses("http://999.1.1.1/"));
        check("out-of-range dotted IPv4 URL rejected", !parses("http://1.2.3.256/"));
        check("out-of-range hexadecimal IPv4 URL rejected", !parses("http://0x100000000/"));
        check("invalid octal IPv4 URL rejected", !parses("http://08.0.0.1/"));
        check("legacy IPv4 URL accepted and canonicalized", host("http://0x7f000001/", "127.0.0.1"));
        check("decimal IPv4 URL analysed as loopback", hasEvidence("http://2130706433/", "Loopback IPv4"));

        // IPv6 categories and mapped literals.
        check("IPv6 loopback", address("::1", "IPv6", "LOOPBACK", "[::1]"));
        check("IPv6 unspecified", address("::", "IPv6", "UNSPECIFIED", "[::]"));
        check("IPv6 private ULA", category("fd12:3456::1", "PRIVATE"));
        check("IPv6 link-local", category("fe80::1", "LINK_LOCAL"));
        check("IPv4-mapped IPv6", mappedAddress("::ffff:192.0.2.1", "192.0.2.1"));
        check("IPv4-mapped IPv6 canonical form", address("::ffff:192.0.2.1", "IPv6", "IPV4_MAPPED", "[::ffff:c000:201]"));
        check("IPv4-mapped URL accepted and explained", hasEvidence("https://[::ffff:192.0.2.1]/", "IPv4-mapped IPv6 address"));
        check("invalid IPv6 is not classified", !AddressClassifier.classify("[2001:db8:::1]").isAddress());
        check("IPv4 tail before IPv6 compression is rejected", !AddressClassifier.classify("1:2:3:4:5:6:192.0.2.1::").isAddress());
        check("IPv6 URL parser accepts bracketed literal", host("https://[fe80::1]/", "[fe80::1]"));

        // PSL exact, private, wildcard, exception and implicit-default behavior.
        check("PSL version loaded locally", PublicSuffixList.getDefault().getVersion().startsWith("2026-12-21"));
        check("PSL exact multi-label rule", domain("mail.example.co.uk", ".co.uk", "example.co.uk", true));
        check("PSL explicit single-label rule", domain("example.com", ".com", "example.com", true));
        check("PSL private-domain rule", domain("alice.github.io", ".github.io", "alice.github.io", true));
        check("PSL wildcard rule", domain("shop.foo.ck", ".foo.ck", "shop.foo.ck", true));
        check("PSL exception rule", domain("www.ck", ".ck", "www.ck", true));
        check("PSL exception also applies below exception name", domain("mail.www.ck", ".ck", "www.ck", true));
        check("PSL implicit default rule", domain("shop.notarealtld", ".notarealtld", "shop.notarealtld", false));

        // Safe underscore and internationalized hostname handling.
        check("underscore hostname accepted", host("https://_dmarc.example.com/", "_dmarc.example.com"));
        check("underscore subdomain analysed", domain("_dmarc.example.com", ".com", "example.com", true));
        check("underscore label cannot start with hyphen", !parses("https://-x_.example/"));
        check("underscore label cannot end with hyphen", !parses("https://_-.example/"));
        check("Unicode hostname accepted and IDNA-normalized", host("https://bücher.de/", "xn--bcher-kva.de"));
        check("Unicode hostname gets PSL analysis", domain("bücher.de", ".de", "xn--bcher-kva.de", true));
        check("malformed hostname rejected", !parses("https://bad..example.com/"));
        check("hostname with space rejected", !parses("https://bad host.example/"));

        System.out.println(failed + " test(s) failed.");
        if (failed > 0) System.exit(1);
    }

    private static boolean parses(String url) {
        return new Urlparser().parse(url);
    }

    private static boolean host(String url, String expected) {
        Urlparser parser = new Urlparser();
        return parser.parse(url) && expected.equals(parser.getHost());
    }

    private static boolean has(String url, String rule) {
        Urlparser parser = new Urlparser();
        if (!parser.parse(url)) return false;
        UrlAnalyser analyser = new UrlAnalyser();
        analyser.analyze(parser);
        return analyser.getFindings().stream().anyMatch(f -> f.getRuleId().equals(rule));
    }

    private static String assessment(String url) {
        Urlparser parser = new Urlparser();
        if (!parser.parse(url)) return "INVALID";
        UrlAnalyser analyser = new UrlAnalyser();
        analyser.analyze(parser);
        return analyser.getAssessment();
    }

    private static boolean hasEvidence(String url, String expectedText) {
        Urlparser parser = new Urlparser();
        if (!parser.parse(url)) return false;
        UrlAnalyser analyser = new UrlAnalyser();
        analyser.analyze(parser);
        return analyser.getFindings().stream().anyMatch(f -> f.getEvidence().contains(expectedText));
    }

    private static boolean address(String input, String family, String category, String canonical) {
        AddressClassifier.AddressInfo info = AddressClassifier.classify(input);
        return info.isAddress() && family.equals(info.getFamily())
                && category.equals(info.getCategory()) && canonical.equals(info.getCanonicalAddress());
    }

    private static boolean category(String input, String category) {
        AddressClassifier.AddressInfo info = AddressClassifier.classify(input);
        return info.isAddress() && category.equals(info.getCategory());
    }

    private static boolean mappedAddress(String input, String mappedIpv4) {
        AddressClassifier.AddressInfo info = AddressClassifier.classify(input);
        return info.isAddress() && "IPv6".equals(info.getFamily())
                && "IPV4_MAPPED".equals(info.getCategory())
                && mappedIpv4.equals(info.getMappedIpv4());
    }

    private static boolean domain(String input, String suffix, String registeredDomain, boolean known) {
        DomainAnalyser analyser = new DomainAnalyser();
        analyser.analyze(input);
        return suffix.equals(analyser.getPublicSuffix())
                && registeredDomain.equals(analyser.getRegisteredDomain())
                && known == analyser.isSuffixKnown();
    }

    private static void check(String name, boolean passed) {
        System.out.println((passed ? "PASS: " : "FAIL: ") + name);
        if (!passed) failed++;
    }
}
