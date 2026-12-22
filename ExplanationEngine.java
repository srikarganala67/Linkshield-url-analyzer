
public class ExplanationEngine {

    private final EvidenceEngine evidenceEngine;
    private final ConfidenceAnalyser confidenceAnalyser;

    public ExplanationEngine() {

        evidenceEngine = new EvidenceEngine();
        confidenceAnalyser = new ConfidenceAnalyser();
    }

    public void displayFinding(Finding finding) {

        String evidenceType =
            evidenceEngine.classify(finding);

        String evidenceDescription =
            evidenceEngine.describe(evidenceType);

        String confidence =
            confidenceAnalyser.getConfidence(finding);

        String confidenceExplanation =
            confidenceAnalyser.getConfidenceExplanation(finding);

        System.out.println("\n==================================");

        System.out.println("FINDING: " + finding.getRuleId());

        System.out.println("----------------------------------");

        System.out.println("Category: " + finding.getCategory());
        System.out.println("Severity: " + finding.getSeverity());
        System.out.println("Risk points: +" + finding.getPoints());

        System.out.println("\n[1] OBSERVED EVIDENCE");

        System.out.println(finding.getEvidence());

        System.out.println("\n[2] EVIDENCE CLASSIFICATION");

        System.out.println(evidenceType);
        System.out.println(evidenceDescription);

        System.out.println("\n[3] WHY IT MATTERS");

        System.out.println(finding.getExplanation());

        System.out.println("\n[4] OBSERVATION CONFIDENCE");

        System.out.println(confidence);
        System.out.println(confidenceExplanation);

        System.out.println("\n[5] WHAT THIS DOES NOT PROVE");

        System.out.println(finding.getLimitations());

        System.out.println("\n[6] RECOMMENDED ACTION");

        System.out.println(finding.getRecommendation());

        System.out.println("==================================");
    }
}
