import java.math.BigInteger;
import java.net.IDN;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** DNS-free parsing and classification for IP literals and URL hostnames. */
public final class AddressClassifier {
    private static final BigInteger MAX_UINT32 = BigInteger.ONE.shiftLeft(32).subtract(BigInteger.ONE);

    private AddressClassifier() { }

    public static final class AddressInfo {
        private final String family;
        private final String category;
        private final String canonicalAddress;
        private final String mappedIpv4;

        private AddressInfo(String family, String category, String canonicalAddress, String mappedIpv4) {
            this.family = family;
            this.category = category;
            this.canonicalAddress = canonicalAddress;
            this.mappedIpv4 = mappedIpv4;
        }

        private static AddressInfo notAddress() {
            return new AddressInfo("NONE", "NOT_IP", "", "");
        }

        public boolean isAddress() { return !"NONE".equals(family); }
        public String getFamily() { return family; }
        public String getCategory() { return category; }
        public String getCanonicalAddress() { return canonicalAddress; }
        public String getMappedIpv4() { return mappedIpv4; }
    }

    /** Classify an IP literal; performs no DNS lookups or network access. */
    public static AddressInfo classify(String input) {
        if (input == null || input.isEmpty()) return AddressInfo.notAddress();
        String value = input.trim();
        if (value.isEmpty()) return AddressInfo.notAddress();

        boolean bracketed = value.startsWith("[") && value.endsWith("]");
        if (bracketed) value = value.substring(1, value.length() - 1);
        else if (value.startsWith("[") || value.endsWith("]")) return AddressInfo.notAddress();

        if (value.indexOf(':') >= 0) {
            return classifyIpv6(value);
        }
        if (bracketed) return AddressInfo.notAddress();
        return classifyIpv4(value);
    }

    /**
     * Return a canonical, lowercase ASCII host suitable for comparison and the PSL,
     * or null when the hostname is malformed or contains unsafe host delimiters.
     * IPv4 legacy numeric forms are canonicalized to dotted decimal.
     */
    public static String normalizeHostname(String input) {
        if (input == null) return null;
        String value = input.trim();
        if (value.isEmpty()) return null;
        AddressInfo address = classify(value);
        if (address.isAddress()) return address.getCanonicalAddress();
        if (value.startsWith("[") || value.endsWith("]") || value.indexOf(':') >= 0) return null;
        // Numeric-ending hosts are IPv4 candidates under URL host parsing rules.
        // If their full address is malformed, do not reinterpret them as DNS names.
        if (endsInIpv4Number(value)) return null;
        return normalizeDnsName(value);
    }

    /** Normalize a DNS name or PSL rule to lowercase ASCII (IDNA A-labels). */
    public static String normalizeDnsName(String input) {
        if (input == null) return null;
        String name = input.trim()
                .replace('\u3002', '.')
                .replace('\uff0e', '.')
                .replace('\uff61', '.');
        if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
        if (name.isEmpty() || name.length() > 1024) return null;

        String[] labels = name.split("\\.", -1);
        if (labels.length == 0) return null;
        List<String> asciiLabels = new ArrayList<>(labels.length);
        for (String label : labels) {
            if (label.isEmpty()) return null;
            String ascii;
            if (isUnderscoreLabel(label)) {
                ascii = label.toLowerCase(Locale.ROOT);
            } else {
                try {
                    ascii = IDN.toASCII(label, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
                } catch (IllegalArgumentException ex) {
                    return null;
                }
                if (ascii.isEmpty() || ascii.length() > 63 || ascii.startsWith("-") || ascii.endsWith("-")) {
                    return null;
                }
                for (int i = 0; i < ascii.length(); i++) {
                    char c = ascii.charAt(i);
                    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return null;
                }
            }
            if (ascii.length() > 63) return null;
            asciiLabels.add(ascii);
        }
        String normalized = String.join(".", asciiLabels);
        return normalized.length() <= 253 ? normalized : null;
    }

    private static boolean isUnderscoreLabel(String label) {
        if (label.indexOf('_') < 0) return false;
        if (label.startsWith("-") || label.endsWith("-")) return false;
        for (int i = 0; i < label.length(); i++) {
            char c = label.charAt(i);
            if (c > 0x7f || !(isAsciiAlphaNumeric(c) || c == '_' || c == '-')) return false;
        }
        return true;
    }

    private static boolean endsInIpv4Number(String hostname) {
        String value = hostname.endsWith(".")
                ? hostname.substring(0, hostname.length() - 1) : hostname;
        if (value.isEmpty()) return false;
        String[] labels = value.split("\\.", -1);
        return parseIpv4Component(labels[labels.length - 1]) != null;
    }

    private static boolean isAsciiAlphaNumeric(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    private static AddressInfo classifyIpv4(String input) {
        Long value = parseIpv4Number(input);
        if (value == null) return AddressInfo.notAddress();
        long address = value;
        int a = (int) ((address >>> 24) & 255);
        int b = (int) ((address >>> 16) & 255);
        int c = (int) ((address >>> 8) & 255);
        int d = (int) (address & 255);
        String category;
        if (address == 0) category = "UNSPECIFIED";
        else if (a == 127) category = "LOOPBACK";
        else if (a == 169 && b == 254) category = "LINK_LOCAL";
        else if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) category = "PRIVATE";
        else category = "OTHER";
        return new AddressInfo("IPv4", category, a + "." + b + "." + c + "." + d, "");
    }

    /** WHATWG-style IPv4 numbers: 1-4 parts, decimal, 0x hex, leading-zero octal. */
    private static Long parseIpv4Number(String input) {
        String value = input;
        if (value.endsWith(".")) value = value.substring(0, value.length() - 1);
        if (value.isEmpty()) return null;
        String[] parts = value.split("\\.", -1);
        if (parts.length < 1 || parts.length > 4) return null;
        BigInteger[] numbers = new BigInteger[parts.length];
        for (int i = 0; i < parts.length; i++) {
            if (parts[i].length() > 64) return null;
            numbers[i] = parseIpv4Component(parts[i]);
            if (numbers[i] == null) return null;
            if (i < parts.length - 1 && numbers[i].compareTo(BigInteger.valueOf(255)) > 0) return null;
        }
        int finalBits = 8 * (5 - parts.length);
        BigInteger maxFinal = BigInteger.ONE.shiftLeft(finalBits).subtract(BigInteger.ONE);
        BigInteger last = numbers[parts.length - 1];
        if (last.compareTo(maxFinal) > 0) return null;

        BigInteger whole = last;
        for (int i = 0; i < parts.length - 1; i++) {
            whole = whole.add(numbers[i].shiftLeft(8 * (3 - i)));
        }
        if (whole.signum() < 0 || whole.compareTo(MAX_UINT32) > 0) return null;
        return whole.longValue();
    }

    private static BigInteger parseIpv4Component(String part) {
        if (part.isEmpty()) return null;
        int radix = 10;
        String digits = part;
        if (part.length() >= 2 && part.charAt(0) == '0' && (part.charAt(1) == 'x' || part.charAt(1) == 'X')) {
            radix = 16;
            digits = part.substring(2);
            if (digits.isEmpty()) return BigInteger.ZERO;
        } else if (part.length() >= 2 && part.charAt(0) == '0') {
            radix = 8;
            digits = part.substring(1);
            if (digits.isEmpty()) return BigInteger.ZERO;
        }
        for (int i = 0; i < digits.length(); i++) {
            int digit = Character.digit(digits.charAt(i), radix);
            if (digit < 0 || digits.charAt(i) > 0x7f) return null;
        }
        try {
            return new BigInteger(digits, radix);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static AddressInfo classifyIpv6(String input) {
        String value = input;
        int zone = value.indexOf('%');
        if (zone >= 0) {
            if (!value.startsWith("%25", zone) || zone == value.length() - 3) return AddressInfo.notAddress();
            String zoneId = value.substring(zone + 3);
            for (int i = 0; i < zoneId.length(); i++) {
                char c = zoneId.charAt(i);
                if (!(isAsciiAlphaNumeric(c) || c == '_' || c == '-' || c == '.' || c == '~')) return AddressInfo.notAddress();
            }
            value = value.substring(0, zone);
        }
        int[] words = parseIpv6Words(value);
        if (words == null) return AddressInfo.notAddress();

        boolean allZero = true;
        for (int word : words) if (word != 0) { allZero = false; break; }
        boolean loopback = true;
        for (int i = 0; i < 7; i++) if (words[i] != 0) { loopback = false; break; }
        loopback &= words[7] == 1;
        boolean mapped = true;
        for (int i = 0; i < 5; i++) if (words[i] != 0) { mapped = false; break; }
        mapped &= words[5] == 0xffff;

        String category;
        String mappedIpv4 = "";
        if (allZero) category = "UNSPECIFIED";
        else if (loopback) category = "LOOPBACK";
        else if (mapped) {
            category = "IPV4_MAPPED";
            mappedIpv4 = ((words[6] >>> 8) & 255) + "." + (words[6] & 255) + "." + ((words[7] >>> 8) & 255) + "." + (words[7] & 255);
        } else if ((words[0] & 0xffc0) == 0xfe80) category = "LINK_LOCAL";
        else if ((words[0] & 0xfe00) == 0xfc00) category = "PRIVATE";
        else category = "OTHER";
        return new AddressInfo("IPv6", category, "[" + formatIpv6(words) + "]", mappedIpv4);
    }

    private static int[] parseIpv6Words(String input) {
        if (input.isEmpty() || input.contains(":::")) return null;
        int compression = input.indexOf("::");
        if (compression >= 0 && input.indexOf("::", compression + 2) >= 0) return null;
        List<Integer> left = new ArrayList<>();
        List<Integer> right = new ArrayList<>();
        if (compression < 0) {
            if (!parseIpv6Side(input, left, true)) return null;
            if (left.size() != 8) return null;
            return toWords(left);
        }

        String leftText = input.substring(0, compression);
        String rightText = input.substring(compression + 2);
        // An embedded dotted IPv4 form, when present, must be the final 32 bits.
        if (!leftText.isEmpty() && !parseIpv6Side(leftText, left, false)) return null;
        if (!rightText.isEmpty() && !parseIpv6Side(rightText, right, true)) return null;
        int explicit = left.size() + right.size();
        if (explicit >= 8) return null; // :: must represent at least one zero word.
        int[] words = new int[8];
        int index = 0;
        for (int word : left) words[index++] = word;
        index = 8 - right.size();
        for (int word : right) words[index++] = word;
        return words;
    }

    private static boolean parseIpv6Side(String text, List<Integer> words, boolean mayContainIpv4AtEnd) {
        String[] parts = text.split(":", -1);
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) return false;
            if (part.indexOf('.') >= 0) {
                if (!mayContainIpv4AtEnd || i != parts.length - 1) return false;
                int[] octets = parseStrictIpv4(part);
                if (octets == null) return false;
                words.add((octets[0] << 8) | octets[1]);
                words.add((octets[2] << 8) | octets[3]);
            } else {
                if (part.length() > 4) return false;
                int value = 0;
                for (int j = 0; j < part.length(); j++) {
                    int digit = Character.digit(part.charAt(j), 16);
                    if (digit < 0 || part.charAt(j) > 0x7f) return false;
                    value = (value << 4) | digit;
                }
                words.add(value);
            }
        }
        return true;
    }

    private static int[] parseStrictIpv4(String input) {
        String[] parts = input.split("\\.", -1);
        if (parts.length != 4) return null;
        int[] octets = new int[4];
        for (int i = 0; i < 4; i++) {
            if (parts[i].isEmpty()) return null;
            for (int j = 0; j < parts[i].length(); j++) {
                char c = parts[i].charAt(j);
                if (c < '0' || c > '9') return null;
            }
            try {
                octets[i] = Integer.parseInt(parts[i]);
                if (octets[i] > 255) return null;
            } catch (NumberFormatException ex) {
                return null;
            }
        }
        return octets;
    }

    private static int[] toWords(List<Integer> values) {
        int[] words = new int[8];
        for (int i = 0; i < 8; i++) words[i] = values.get(i);
        return words;
    }

    private static String formatIpv6(int[] words) {
        int bestStart = -1;
        int bestLength = 1;
        for (int i = 0; i < words.length;) {
            if (words[i] != 0) { i++; continue; }
            int j = i;
            while (j < words.length && words[j] == 0) j++;
            if (j - i > bestLength) { bestStart = i; bestLength = j - i; }
            i = j;
        }
        if (bestStart < 0) return joinHex(words, 0, words.length);
        String left = joinHex(words, 0, bestStart);
        String right = joinHex(words, bestStart + bestLength, words.length);
        return left + "::" + right;
    }

    private static String joinHex(int[] words, int start, int end) {
        StringBuilder out = new StringBuilder();
        for (int i = start; i < end; i++) {
            if (out.length() > 0) out.append(':');
            out.append(Integer.toHexString(words[i]));
        }
        return out.toString();
    }
}
