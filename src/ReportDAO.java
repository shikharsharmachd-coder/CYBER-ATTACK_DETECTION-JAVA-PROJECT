import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Numbers for the dashboard and the security reports page.
 *
 * "days" = 0 means all time, otherwise only the last N days.
 */
public class ReportDAO {

    /** Everything the dashboard shows, in one JSON object. */
    public static String getDashboard(Connection connection) throws SQLException {

        String countsSql = """
            SELECT
              (SELECT COUNT(*) FROM network_logs)                                   AS total_events,
              (SELECT COUNT(*) FROM network_logs WHERE is_suspicious)               AS suspicious_events,
              (SELECT COUNT(*) FROM alerts WHERE status = 'OPEN')                   AS open_alerts,
              (SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'
                                             AND severity = 'CRITICAL')             AS critical_open,
              (SELECT COUNT(*) FROM alerts WHERE status = 'RESOLVED')               AS resolved_alerts,
              (SELECT COUNT(DISTINCT source_ip) FROM network_logs WHERE is_suspicious) AS flagged_ips,
              (SELECT COUNT(*) FROM blacklisted_ips)                                AS blacklisted_ips
            """;

        String counts = queryOneRow(connection, countsSql);

        String daily = queryWithDays(connection, """
            SELECT DATE_FORMAT(event_time, '%Y-%m-%d') AS day,
                   COUNT(*) AS total,
                   SUM(is_suspicious) AS suspicious
            FROM network_logs
            WHERE event_time >= CURDATE() - INTERVAL ? DAY
            GROUP BY day ORDER BY day
            """, 6);

        String byType = queryList(connection, """
            SELECT threat_type, COUNT(*) AS alerts, SUM(occurrences) AS occurrences
            FROM alerts
            GROUP BY threat_type ORDER BY occurrences DESC
            """);

        String recentAlerts = AlertDAO.getAlerts(connection, "OPEN", 6);
        String topIps = IpDAO.getSuspiciousIps(connection, 5);

        return "{\"counts\":" + counts
                + ",\"daily\":" + daily
                + ",\"by_type\":" + byType
                + ",\"recent_alerts\":" + recentAlerts
                + ",\"top_ips\":" + topIps + "}";
    }

    /** The security report for a chosen period. */
    public static String getReport(Connection connection, int days) throws SQLException {

        // "? = 0 OR ..." lets the same query work for "all time" (days = 0).
        // "(? - 1)" because today counts as day one: 7 days = today + the 6 days before.
        String logFilter = " WHERE (? = 0 OR event_time >= CURDATE() - INTERVAL (? - 1) DAY) ";
        String alertFilter = " WHERE (? = 0 OR first_seen >= CURDATE() - INTERVAL (? - 1) DAY) ";

        String summary = queryWithPeriod(connection, """
            SELECT COUNT(*) AS total_events,
                   COALESCE(SUM(is_suspicious), 0) AS suspicious_events,
                   COUNT(DISTINCT source_ip) AS unique_ips,
                   COUNT(DISTINCT CASE WHEN is_suspicious THEN source_ip END) AS flagged_ips
            FROM network_logs
            """ + logFilter, days, true);

        String alertSummary = queryWithPeriod(connection, """
            SELECT COUNT(*) AS total_alerts,
                   COALESCE(SUM(status = 'OPEN'), 0) AS open_alerts,
                   COALESCE(SUM(status = 'RESOLVED'), 0) AS resolved_alerts,
                   COALESCE(SUM(occurrences), 0) AS attack_events
            FROM alerts
            """ + alertFilter, days, true);

        String daily = queryWithPeriod(connection, """
            SELECT DATE_FORMAT(event_time, '%Y-%m-%d') AS day,
                   COUNT(*) AS total, SUM(is_suspicious) AS suspicious
            FROM network_logs
            """ + logFilter + " GROUP BY day ORDER BY day", days, false);

        String byType = queryWithPeriod(connection, """
            SELECT threat_type, severity, COUNT(*) AS alerts, SUM(occurrences) AS occurrences
            FROM alerts
            """ + alertFilter + " GROUP BY threat_type, severity ORDER BY occurrences DESC", days, false);

        String bySeverity = queryWithPeriod(connection, """
            SELECT severity, COUNT(*) AS alerts
            FROM alerts
            """ + alertFilter
                + " GROUP BY severity ORDER BY FIELD(severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW')",
                days, false);

        String byEventType = queryWithPeriod(connection, """
            SELECT event_type, COUNT(*) AS total, SUM(is_suspicious) AS suspicious
            FROM network_logs
            """ + logFilter + " GROUP BY event_type ORDER BY total DESC", days, false);

        String topIps = IpDAO.getSuspiciousIps(connection, 10);

        return "{\"days\":" + days
                + ",\"summary\":" + summary
                + ",\"alert_summary\":" + alertSummary
                + ",\"daily\":" + daily
                + ",\"by_type\":" + byType
                + ",\"by_severity\":" + bySeverity
                + ",\"by_event_type\":" + byEventType
                + ",\"top_ips\":" + topIps + "}";
    }

    /** All alerts of the period as CSV text, for "Export CSV". */
    public static String exportAlertsCsv(Connection connection, int days) throws SQLException {

        String sql = """
            SELECT alert_id, ip_address, threat_type, severity, occurrences, status,
                   DATE_FORMAT(first_seen, '%Y-%m-%d %H:%i:%s') AS first_seen,
                   DATE_FORMAT(last_seen, '%Y-%m-%d %H:%i:%s') AS last_seen,
                   resolved_by, description
            FROM alerts
            WHERE (? = 0 OR first_seen >= CURDATE() - INTERVAL (? - 1) DAY)
            ORDER BY first_seen DESC
            """;

        StringBuilder csv = new StringBuilder(
                "alert_id,ip_address,threat_type,severity,occurrences,status,"
                        + "first_seen,last_seen,resolved_by,description\n");

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setInt(1, days);
            statement.setInt(2, days);

            try (ResultSet rs = statement.executeQuery()) {
                while (rs.next()) {
                    for (int i = 1; i <= 10; i++) {
                        if (i > 1) {
                            csv.append(",");
                        }
                        csv.append(csvField(rs.getString(i)));
                    }
                    csv.append("\n");
                }
            }
        }

        return csv.toString();
    }

    /**
     * Makes a value safe for a CSV file: wraps it in quotes, doubles inner
     * quotes, and puts ' in front of values starting with = + - @ so that
     * Excel does not run them as formulas (called "CSV injection").
     */
    private static String csvField(String value) {
        if (value == null) {
            return "";
        }
        if (!value.isEmpty() && "=+-@".indexOf(value.charAt(0)) >= 0) {
            value = "'" + value;
        }
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    // ---------- small helpers ----------

    private static String queryOneRow(Connection connection, String sql) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {
            rs.next();
            return JsonUtil.rowToJson(rs);
        }
    }

    /** Runs a query without parameters, returns a JSON array. */
    private static String queryList(Connection connection, String sql) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {
            return JsonUtil.resultSetToJson(rs);
        }
    }

    /** Runs a query with a single ? for the number of days, returns a JSON array. */
    private static String queryWithDays(Connection connection, String sql, int days)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setInt(1, days);
            try (ResultSet rs = statement.executeQuery()) {
                return JsonUtil.resultSetToJson(rs);
            }
        }
    }

    /** Runs a query that uses the "(? = 0 OR ... ? DAY)" filter (two placeholders). */
    private static String queryWithPeriod(Connection connection, String sql, int days,
                                          boolean singleRow) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setInt(1, days);
            statement.setInt(2, days);
            try (ResultSet rs = statement.executeQuery()) {
                if (singleRow) {
                    rs.next();
                    return JsonUtil.rowToJson(rs);
                }
                return JsonUtil.resultSetToJson(rs);
            }
        }
    }
}
