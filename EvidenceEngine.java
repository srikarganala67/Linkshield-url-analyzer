
public class EvidenceEngine {

    public String classify(Finding finding) {

        String rule = finding.getRuleId();

        if (rule.equals("URL_001")) {
            return "INPUT VALIDATION";
        }

        if (rule.startsWith("TRANSPORT_")) {
            return "DIRECT URL OBSERVATION";
        }

        if (rule.equals("HOSTNAME_001")) {
            return "DIRECT HOSTNAME OBSERVATION";
        }

        if (rule.equals("HOSTNAME_002")) {
            return "STRUCTURAL HEURISTIC";
        }

        if (rule.equals("HOSTNAME_003")) {
            return "STRUCTURAL OBSERVATION";
        }

        if (rule.startsWith("ENCODING_")) {
            return "URL ENCODING OBSERVATION";
        }

        if (rule.startsWith("KEYWORD_")) {
            return "TEXTUAL PATTERN MATCH";
        }

        if (rule.startsWith("STRUCTURE_")) {
            return "URL STRUCTURE OBSERVATION";
        }

        if (rule.startsWith("TRACKER_")) {
            return "PASSIVE TRACKING INDICATOR";
        }

        return "GENERAL HEURISTIC";
    }

    public String describe(String evidenceType) {

        switch (evidenceType) {

            case "INPUT VALIDATION":
                return "The input was checked for basic URL validity.";

            case "DIRECT URL OBSERVATION":
                return "The property was directly observed in the supplied URL.";

            case "DIRECT HOSTNAME OBSERVATION":
                return "The hostname or IP address was directly examined.";

            case "STRUCTURAL HEURISTIC":
                return "A hostname pattern was identified using LinkShield's local structural rules.";

            case "STRUCTURAL OBSERVATION":
                return "The hostname structure was measured directly.";

            case "URL ENCODING OBSERVATION":
                return "The URL was inspected for percent-encoded or malformed sequences.";

            case "TEXTUAL PATTERN MATCH":
                return "A configured word or phrase was found in the URL text.";

            case "URL STRUCTURE OBSERVATION":
                return "A structural property of the URL was examined.";

            case "PASSIVE TRACKING INDICATOR":
                return "A local hostname or path indicator suggested possible tracking or IP-logger terminology.";

            default:
                return "A configured local analysis rule produced this finding.";
        }
    }
}
