import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/** Offline implementation of the Public Suffix List prevailing-rule algorithm. */
public final class PublicSuffixList {
    private final Set<String> exactRules;
    private final Set<String> wildcardRules;
    private final Set<String> exceptionRules;
    private final String version;
    private final int ruleCount;

    private PublicSuffixList(Set<String> exactRules, Set<String> wildcardRules,
                             Set<String> exceptionRules, String version) {
        this.exactRules = exactRules;
        this.wildcardRules = wildcardRules;
        this.exceptionRules = exceptionRules;
        this.version = version;
        this.ruleCount = exactRules.size() + wildcardRules.size() + exceptionRules.size();
    }

    public static PublicSuffixList getDefault() {
        return Holder.INSTANCE;
    }

    private static final class Holder {
        private static final PublicSuffixList INSTANCE = loadDefault();
    }

    private static PublicSuffixList loadDefault() {
        Path file = findListFile();
        if (file == null) {
            throw new IllegalStateException("Vendored web/public_suffix_list.dat was not found from the working directory or class location.");
        }
        try {
            return load(file);
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to load vendored PSL snapshot: " + file, ex);
        }
    }

    private static Path findListFile() {
        Set<Path> roots = new LinkedHashSet<>();
        addAncestors(roots, Paths.get("").toAbsolutePath().normalize());
        try {
            Path classes = Paths.get(PublicSuffixList.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI()).toAbsolutePath().normalize();
            addAncestors(roots, Files.isDirectory(classes) ? classes : classes.getParent());
        } catch (Exception ignored) {
            // Working-directory roots remain available as a fallback.
        }
        for (Path root : roots) {
            Path candidate = root.resolve("web").resolve("public_suffix_list.dat");
            if (Files.isRegularFile(candidate)) return candidate;
            Path direct = root.resolve("public_suffix_list.dat");
            if (Files.isRegularFile(direct)) return direct;
        }
        return null;
    }

    private static void addAncestors(Set<Path> roots, Path start) {
        for (Path current = start; current != null; current = current.getParent()) {
            roots.add(current);
        }
    }

    public static PublicSuffixList load(Path path) throws IOException {
        Set<String> exact = new HashSet<>();
        Set<String> wildcard = new HashSet<>();
        Set<String> exceptions = new HashSet<>();
        String version = "unknown";

        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String trimmed = line.trim();
                if (trimmed.startsWith("// VERSION:")) {
                    version = trimmed.substring("// VERSION:".length()).trim();
                    continue;
                }
                if (trimmed.isEmpty() || trimmed.startsWith("//")) continue;

                int comment = trimmed.indexOf("//");
                if (comment >= 0) trimmed = trimmed.substring(0, comment).trim();
                if (trimmed.isEmpty()) continue;

                boolean exception = trimmed.charAt(0) == '!';
                boolean wildcardRule = trimmed.startsWith("*.");
                String rule = exception ? trimmed.substring(1)
                        : wildcardRule ? trimmed.substring(2) : trimmed;
                String normalized = AddressClassifier.normalizeDnsName(rule);
                if (normalized == null) continue;
                if (exception) exceptions.add(normalized);
                else if (wildcardRule) wildcard.add(normalized);
                else exact.add(normalized);
            }
        }
        return new PublicSuffixList(exact, wildcard, exceptions, version);
    }

    /** Resolve the public suffix and rule metadata for a normalized hostname. */
    public Result lookup(String hostname) {
        String normalized = AddressClassifier.normalizeDnsName(hostname);
        if (normalized == null) return new Result("Unknown", 0, false, "");
        String[] labels = normalized.toLowerCase(Locale.ROOT).split("\\.");
        if (labels.length == 0) return new Result("Unknown", 0, false, "");

        // Exceptions override exact/wildcard rules and remove their leftmost label.
        int exceptionStart = -1;
        int exceptionLength = -1;
        for (int start = 0; start < labels.length; start++) {
            String candidate = join(labels, start, labels.length);
            if (exceptionRules.contains(candidate) && labels.length - start > exceptionLength) {
                exceptionStart = start;
                exceptionLength = labels.length - start;
            }
        }
        if (exceptionStart >= 0) {
            int suffixLabels = Math.max(1, exceptionLength - 1);
            return result(labels, suffixLabels, true, "!" + join(labels, exceptionStart, labels.length));
        }

        int bestLabels = 1; // PSL implicit default rule: *
        boolean explicitMatch = false;
        String matchedRule = "*";
        for (int start = 0; start < labels.length; start++) {
            String candidate = join(labels, start, labels.length);
            int count = labels.length - start;
            if (exactRules.contains(candidate)) {
                explicitMatch = true;
                if (count >= bestLabels) {
                    bestLabels = count;
                    matchedRule = candidate;
                }
            }
            // A wildcard suffix has one additional label immediately to its left.
            if (start > 0) {
                String wildcardBase = join(labels, start, labels.length);
                int wildcardCount = labels.length - start + 1;
                if (wildcardRules.contains(wildcardBase) && wildcardCount > bestLabels) {
                    bestLabels = wildcardCount;
                    explicitMatch = true;
                    matchedRule = "*." + wildcardBase;
                }
            }
        }
        return result(labels, bestLabels, explicitMatch, matchedRule);
    }

    private static Result result(String[] labels, int suffixLabels, boolean known, String rule) {
        suffixLabels = Math.min(Math.max(suffixLabels, 1), labels.length);
        String suffix = join(labels, labels.length - suffixLabels, labels.length);
        return new Result("." + suffix, suffixLabels, known, rule);
    }

    private static String join(String[] labels, int start, int end) {
        StringBuilder out = new StringBuilder();
        for (int i = start; i < end; i++) {
            if (out.length() > 0) out.append('.');
            out.append(labels[i]);
        }
        return out.toString();
    }

    public String getVersion() { return version; }
    public int getRuleCount() { return ruleCount; }

    public static final class Result {
        private final String publicSuffix;
        private final int suffixLabelCount;
        private final boolean known;
        private final String matchedRule;

        private Result(String publicSuffix, int suffixLabelCount, boolean known, String matchedRule) {
            this.publicSuffix = publicSuffix;
            this.suffixLabelCount = suffixLabelCount;
            this.known = known;
            this.matchedRule = matchedRule;
        }
        public String getPublicSuffix() { return publicSuffix; }
        public int getSuffixLabelCount() { return suffixLabelCount; }
        public boolean isKnown() { return known; }
        public String getMatchedRule() { return matchedRule; }
    }
}
