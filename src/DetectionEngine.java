import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The rule-based detection engine.
 *
 * For each network record it runs EVERY enabled rule (not just the first
 * one that matches) and collects all the detections. For example, one
 * request can be both "SQL injection" and "Attack tool detected".
 */
public class DetectionEngine {

    // All 12 rules, looked up by their code (e.g. "PORT_SCAN" -> PortScanRule)
    private static final Map<String, Rule> RULES = new HashMap<>();

    static {
        Rule[] allRules = {
                new BruteForceRule(),
                new BlacklistRule(),
                new PortScanRule(),
                new DosFloodRule(),
                new SqlInjectionRule(),
                new XssRule(),
                new PathTraversalRule(),
                new CommandInjectionRule(),
                new OffHoursLoginRule(),
                new DataExfiltrationRule(),
                new ScannerToolRule(),
                new InvalidIpRule()
        };

        for (Rule rule : allRules) {
            RULES.put(rule.getCode(), rule);
        }
    }

    /**
     * Analyses one record.
     *
     * @param log        the record (already saved, so time-window counts include it)
     * @param settings   rule settings loaded from the detection_rules table
     * @param connection database connection for rules that count earlier records
     * @return every rule that matched (an empty list means the record looks normal)
     */
    public static List<Detection> analyze(NetworkLog log,
                                          List<DetectionRule> settings,
                                          Connection connection) throws SQLException {

        List<Detection> detections = new ArrayList<>();

        for (DetectionRule setting : settings) {

            if (!setting.isEnabled()) {
                continue;   // admin switched this rule off
            }

            Rule rule = RULES.get(setting.getCode());

            if (rule == null) {
                continue;   // a row in the table with no Java class - ignore it
            }

            String message = rule.check(log, setting, connection);

            if (message != null) {
                detections.add(new Detection(
                        setting.getCode(),
                        setting.getName(),
                        setting.getSeverity(),
                        setting.getRiskPoints(),
                        message
                ));
            }
        }

        return detections;
    }
}
