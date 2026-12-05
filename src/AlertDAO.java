import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;

/**
 * Database access for security alerts (table: alerts).
 */
public class AlertDAO {

    /**
     * If the same IP keeps repeating the same attack, we do not want 500
     * identical alerts. So: if an OPEN alert for this IP + rule was seen in
     * the last 10 minutes, we just add 1 to its "occurrences" counter.
     */
    private static final int REPEAT_WINDOW_MINUTES = 10;

    public static void createOrUpdateAlert(Connection connection, NetworkLog log,
                                           Detection detection) throws SQLException {

        Integer existingId = findRecentOpenAlert(connection, log, detection.getRuleCode());

        if (existingId != null) {

            String sql = """
                UPDATE alerts
                SET occurrences = occurrences + 1,
                    last_seen = GREATEST(last_seen, ?),
                    description = ?
                WHERE alert_id = ?
                """;

            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setTimestamp(1, Timestamp.valueOf(log.getEventTime()));
                statement.setString(2, detection.getMessage());
                statement.setInt(3, existingId);
                statement.executeUpdate();
            }
            return;
        }

        String sql = """
            INSERT INTO alerts
            (log_id, ip_address, rule_code, threat_type, severity,
             description, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            Timestamp time = Timestamp.valueOf(log.getEventTime());
            statement.setInt(1, log.getLogId());
            statement.setString(2, log.getSourceIp());
            statement.setString(3, detection.getRuleCode());
            statement.setString(4, detection.getThreatName());
            statement.setString(5, detection.getSeverity());
            statement.setString(6, detection.getMessage());
            statement.setTimestamp(7, time);
            statement.setTimestamp(8, time);
            statement.executeUpdate();
        }
    }

    private static Integer findRecentOpenAlert(Connection connection, NetworkLog log,
                                               String ruleCode) throws SQLException {

        String sql = """
            SELECT alert_id FROM alerts
            WHERE ip_address = ? AND rule_code = ? AND status = 'OPEN'
              AND last_seen >= ?
            ORDER BY last_seen DESC
            LIMIT 1
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, log.getSourceIp());
            statement.setString(2, ruleCode);
            statement.setTimestamp(3, Timestamp.valueOf(
                    log.getEventTime().minusMinutes(REPEAT_WINDOW_MINUTES)));

            try (ResultSet rs = statement.executeQuery()) {
                return rs.next() ? rs.getInt(1) : null;
            }
        }
    }

    /**
     * Alerts as JSON. status = "OPEN", "RESOLVED" or "ALL".
     */
    public static String getAlerts(Connection connection, String status, int limit)
            throws SQLException {

        String sql = """
            SELECT a.alert_id, a.log_id, a.ip_address, a.rule_code, a.threat_type,
                   a.severity, a.description, a.occurrences, a.status, a.resolved_by,
                   DATE_FORMAT(a.first_seen, '%Y-%m-%d %H:%i:%s') AS first_seen,
                   DATE_FORMAT(a.last_seen, '%Y-%m-%d %H:%i:%s') AS last_seen,
                   DATE_FORMAT(a.resolved_at, '%Y-%m-%d %H:%i:%s') AS resolved_at,
                   l.request_data
            FROM alerts a
            JOIN network_logs l ON l.log_id = a.log_id
            """
                + (status.equals("ALL") ? "" : " WHERE a.status = ?")
                + """
             ORDER BY (a.status = 'OPEN') DESC,
                      FIELD(a.severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'),
                      a.last_seen DESC
             LIMIT ?
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            int position = 1;
            if (!status.equals("ALL")) {
                statement.setString(position++, status);
            }
            statement.setInt(position, limit);

            try (ResultSet rs = statement.executeQuery()) {
                return JsonUtil.resultSetToJson(rs);
            }
        }
    }

    /** Marks one alert as resolved. Returns false if it does not exist or is already resolved. */
    public static boolean resolveAlert(Connection connection, int alertId, String adminUsername)
            throws SQLException {

        String sql = """
            UPDATE alerts
            SET status = 'RESOLVED', resolved_by = ?, resolved_at = NOW()
            WHERE alert_id = ? AND status = 'OPEN'
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, adminUsername);
            statement.setInt(2, alertId);
            return statement.executeUpdate() > 0;
        }
    }
}
