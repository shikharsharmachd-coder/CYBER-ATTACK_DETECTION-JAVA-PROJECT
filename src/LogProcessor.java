import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;

/**
 * The complete journey of one network record:
 *
 *   1. save the record in MySQL
 *   2. run the detection engine on it
 *   3. store the result (severity, risk points, explanation) on the record
 *   4. create or update an alert for every rule that matched
 *
 * The form, the CSV upload and the admin login page all use this class,
 * so every record is treated exactly the same way.
 */
public class LogProcessor {

    public static List<Detection> process(Connection connection,
                                          NetworkLog log,
                                          List<DetectionRule> rules) throws SQLException {

        // Step 1 - save first, so that "count events in the last N minutes"
        // also counts this record.
        LogDAO.insertLog(connection, log);

        // Step 2 - run all rules
        List<Detection> detections = DetectionEngine.analyze(log, rules, connection);

        // Step 3 - work out the overall result for this record
        String severity = "INFO";
        int riskPoints = 0;
        StringBuilder result = new StringBuilder();

        for (Detection detection : detections) {

            riskPoints += detection.getRiskPoints();

            if (RiskLevel.severityRank(detection.getSeverity())
                    > RiskLevel.severityRank(severity)) {
                severity = detection.getSeverity();
            }

            if (result.length() > 0) {
                result.append(" | ");
            }
            result.append(detection.getThreatName());
        }

        String summary = detections.isEmpty()
                ? "Normal - no rule matched"
                : result.toString();

        LogDAO.updateDetectionResult(connection, log.getLogId(),
                severity, riskPoints, !detections.isEmpty(), summary);

        // Step 4 - alerts
        for (Detection detection : detections) {
            AlertDAO.createOrUpdateAlert(connection, log, detection);
        }

        return detections;
    }
}
