
import java.util.List;
import java.util.Scanner;

public class Main {

    public static void main(String[] args) {

        Scanner sc = new Scanner(System.in);

        System.out.println("==================================");
        System.out.println("       LINKSHIELD SCANNER");
        System.out.println("==================================");

        System.out.print("Paste URL to analyze: ");

        String input = sc.nextLine().trim();

        if (input.isEmpty()) {

            System.out.println("Error: URL cannot be empty.");
            sc.close();
            return;
        }

        // STEP 1: Parse URL

        Urlparser parser = new Urlparser();

        if (!parser.parse(input)) {

            System.out.println(
                "Invalid or unsupported URL. "
                + "Enter a complete HTTP/HTTPS URL."
            );

            sc.close();
            return;
        }

        // STEP 2: Analyse URL

        UrlAnalyser analyzer = new UrlAnalyser();

        analyzer.analyze(parser);

        // STEP 3: Basic scan report

        System.out.println("\n========== SCAN REPORT ==========");

        System.out.println("URL: " + parser.getUrl());
        System.out.println("Hostname: " + parser.getHost());
        System.out.println("Protocol: " + parser.getScheme());

        if (parser.getPort() != -1) {
            System.out.println("Port: " + parser.getPort());
        }

        System.out.println("Risk points: " + analyzer.getScore());
        System.out.println("Assessment: " + analyzer.getAssessment());

        // STEP 4: Domain intelligence

        DomainAnalyser domainAnalyser =
            analyzer.getDomainAnalyser();

        if (domainAnalyser != null) {
            domainAnalyser.displayReport();
        }

        // STEP 5: Advanced URL structure report

        StructureAnalyser structureAnalyser =
            analyzer.getStructureAnalyser();

        if (structureAnalyser != null) {
            structureAnalyser.displayReport();
        }

        // STEP 6: Explainable findings

        System.out.println(
            "\n========== INVESTIGATION FINDINGS =========="
        );

        List<Finding> findings = analyzer.getFindings();

        ExplanationEngine explanationEngine =
            new ExplanationEngine();

        if (findings.isEmpty()) {

            System.out.println(
                "No configured suspicious patterns were detected."
            );

            System.out.println(
                "This does not guarantee that the URL is safe."
            );

        } else {

            int count = 1;

            for (Finding finding : findings) {

                System.out.println("\nFINDING #" + count);

                explanationEngine.displayFinding(finding);

                count++;
            }
        }

        // STEP 7: Investigation summary

        int warningCount = 0;

        for (Finding finding : findings) {

            if (finding.getPoints() > 0) {
                warningCount++;
            }
        }

        System.out.println(
            "\n========== INVESTIGATION SUMMARY =========="
        );

        System.out.println("Total findings: " + findings.size());

        System.out.println("Warning findings: " + warningCount);

        if (warningCount >= 2) {

            System.out.println(
                "Multiple warning indicators were observed."
            );

        } else if (warningCount == 1) {

            System.out.println(
                "One warning indicator was observed."
            );

        } else {

            System.out.println(
                "No configured warning indicators were observed."
            );
        }

        System.out.println(
            "\nImportant: These findings describe URL characteristics. "
            + "They do not establish that the destination is malicious."
        );

        // STEP 8: Analysis limitations

        System.out.println(
            "\n========== ANALYSIS LIMITATIONS =========="
        );

        System.out.println("Threat intelligence: NOT CHECKED");

        System.out.println(
            "The destination was not opened or contacted."
        );

        System.out.println(
            "Analysis is based on local heuristic rules."
        );

        System.out.println(
            "Domain suffix recognition uses a limited offline database."
        );

        System.out.println(
            "Observation confidence is not a probability of phishing."
        );

        System.out.println(
            "A suspicious indicator is not proof of malicious activity."
        );

        System.out.println("==========================================");

        sc.close();
    }
}
