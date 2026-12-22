
public class ConfidenceAnalyser {

    // =========================================
    // 1. OBSERVATION CONFIDENCE
    // =========================================

    public String getConfidence(Finding finding) {

        if (finding == null) {
            return "LIMITED";
        }

        String ruleId = finding.getRuleId();

        if (ruleId == null || ruleId.isEmpty()) {
            return "LIMITED";
        }

        // -------------------------------------
        // HIGH CONFIDENCE
        // Directly observable URL properties
        // -------------------------------------

        switch (ruleId) {

            case "URL_001":

            case "TRANSPORT_001":

            case "HOSTNAME_001":

            case "HOSTNAME_003":

            case "ENCODING_001":

            case "ENCODING_002":

            case "KEYWORD_LOGIN":

            case "KEYWORD_VERIFY":

            case "KEYWORD_PASSWORD":

            case "KEYWORD_ACCOUNT":

            case "KEYWORD_ACCOUNT_SUSPENDED":

            case "KEYWORD_FREE_GIFT":

            case "KEYWORD_URGENT":

            case "STRUCTURE_002":

            case "STRUCTURE_QUERY_001":

            case "STRUCTURE_QUERY_002":

            case "STRUCTURE_PORT_001":

            case "STRUCTURE_AUTHORITY_001":

                return "HIGH";

            case "TRACKER_KNOWN_SERVICE":

                return "MODERATE";

            // ---------------------------------
            // MODERATE CONFIDENCE
            // Structural interpretations
            // ---------------------------------

            case "HOSTNAME_002":

            case "STRUCTURE_001":
            case "TRACKER_HOSTNAME_PATTERN":
            case "TRACKER_PATH_PATTERN":

                return "MODERATE";

            // ---------------------------------
            // LIMITED CONFIDENCE
            // Unknown or unclassified rules
            // ---------------------------------

            default:

                return "LIMITED";
        }
    }

    // =========================================
    // 2. CONFIDENCE EXPLANATION
    // =========================================

    public String getConfidenceExplanation(Finding finding) {

        if (finding == null) {

            return "Confidence cannot be established because no finding was supplied.";
        }

        String confidence = getConfidence(finding);

        switch (confidence) {

            case "HIGH":

                return
                    "The reported property can be directly checked " +
                    "against the supplied URL. This confidence applies " +
                    "to the observation, not to malicious intent.";

            case "MODERATE":

                return
                    "The observation is based on a structural " +
                    "interpretation. Its significance depends on " +
                    "context and the coverage of LinkShield's rules.";

            case "LIMITED":

                return
                    "The available information is insufficient for " +
                    "a stronger interpretation. Additional context " +
                    "or verification may be necessary.";

            default:

                return
                    "The confidence of this observation could not " +
                    "be determined.";
        }
    }

    // =========================================
    // 3. CONFIDENCE LIMITATION
    // =========================================

    public String getConfidenceLimitation(Finding finding) {

        if (finding == null) {

            return "No finding is available for confidence assessment.";
        }

        return
            "Observation confidence describes how directly the " +
            "reported URL property can be identified. It is not " +
            "a probability that the URL is malicious, fraudulent " +
            "or associated with phishing.";
    }
}

