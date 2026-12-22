
public class Finding {

    private final String ruleId;
    private final String category;
    private final String severity;
    private final String evidence;
    private final String explanation;
    private final String limitations;
    private final String recommendation;
    private final int points;

    public Finding(
            String ruleId,
            String category,
            String severity,
            String evidence,
            String explanation,
            String limitations,
            String recommendation,
            int points) {

        this.ruleId = ruleId;
        this.category = category;
        this.severity = severity;
        this.evidence = evidence;
        this.explanation = explanation;
        this.limitations = limitations;
        this.recommendation = recommendation;
        this.points = points;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getCategory() {
        return category;
    }

    public String getSeverity() {
        return severity;
    }

    public String getEvidence() {
        return evidence;
    }

    public String getExplanation() {
        return explanation;
    }

    public String getLimitations() {
        return limitations;
    }

    public String getRecommendation() {
        return recommendation;
    }

    public int getPoints() {
        return points;
    }
}

