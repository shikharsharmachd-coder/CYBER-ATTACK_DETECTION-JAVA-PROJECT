/**
 * Converts an IP address's risk score into a level.
 *
 * Every time a rule matches, its risk points are added to the IP's score.
 * Example: 3 SQL injections (40 each) = 120 points = CRITICAL.
 */
public class RiskLevel {

    public static String fromScore(int score) {

        if (score >= 100) {
            return "CRITICAL";
        }
        if (score >= 60) {
            return "HIGH";
        }
        if (score >= 30) {
            return "MEDIUM";
        }
        if (score > 0) {
            return "LOW";
        }
        return "SAFE";
    }

    /** Used to pick the "worst" severity when one record matches several rules. */
    public static int severityRank(String severity) {
        return switch (severity) {
            case "CRITICAL" -> 4;
            case "HIGH" -> 3;
            case "MEDIUM" -> 2;
            case "LOW" -> 1;
            default -> 0;   // INFO
        };
    }
}
