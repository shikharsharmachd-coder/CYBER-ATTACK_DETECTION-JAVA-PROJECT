import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;

/**
 * Database access for network activity records (table: network_logs).
 * Every query uses PreparedStatement with ? placeholders, so user input is
 * never pasted into SQL text - this is what prevents SQL injection.
 */
public class LogDAO {

    /** Saves a new record and stores the generated log_id back into the object. */
    public static void insertLog(Connection connection, NetworkLog log) throws SQLException {

        String sql = """
            INSERT INTO network_logs
            (event_time, source_ip, destination_port, protocol, event_type,
             request_data, bytes_transferred, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """;

        try (PreparedStatement statement =
                     connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {

            statement.setTimestamp(1, Timestamp.valueOf(log.getEventTime()));
            statement.setString(2, log.getSourceIp());

            if (log.getDestinationPort() == null) {
                statement.setNull(3, Types.INTEGER);
            } else {
                statement.setInt(3, log.getDestinationPort());
            }

            statement.setString(4, log.getProtocol());
            statement.setString(5, log.getEventType());
            statement.setString(6, log.getRequestData());
            statement.setLong(7, log.getBytesTransferred());
            statement.setString(8, log.getUserAgent());

            statement.executeUpdate();

            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (keys.next()) {
                    log.setLogId(keys.getInt(1));
                }
            }
        }
    }

    /** Stores what the detection engine decided about a record. */
    public static void updateDetectionResult(Connection connection, int logId,
                                             String severity, int riskPoints,
                                             boolean suspicious, String result)
            throws SQLException {

        String sql = """
            UPDATE network_logs
            SET severity = ?, risk_points = ?, is_suspicious = ?, detection_result = ?
            WHERE log_id = ?
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, severity);
            statement.setInt(2, riskPoints);
            statement.setBoolean(3, suspicious);
            statement.setString(4, result.length() > 500 ? result.substring(0, 500) : result);
            statement.setInt(5, logId);
            statement.executeUpdate();
        }
    }

    /**
     * Counts events from one IP between two times.
     * eventType = null means "count every type of event".
     * Used by the Brute-force and DoS rules.
     */
    public static int countEvents(Connection connection, String ip, String eventType,
                                  LocalDateTime from, LocalDateTime to) throws SQLException {

        String sql = "SELECT COUNT(*) FROM network_logs "
                + "WHERE source_ip = ? AND event_time BETWEEN ? AND ?"
                + (eventType == null ? "" : " AND event_type = ?");

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, ip);
            statement.setTimestamp(2, Timestamp.valueOf(from));
            statement.setTimestamp(3, Timestamp.valueOf(to));

            if (eventType != null) {
                statement.setString(4, eventType);
            }

            try (ResultSet rs = statement.executeQuery()) {
                rs.next();
                return rs.getInt(1);
            }
        }
    }

    /** Counts how many DIFFERENT ports one IP touched between two times (Port-scan rule). */
    public static int countDistinctPorts(Connection connection, String ip,
                                         LocalDateTime from, LocalDateTime to)
            throws SQLException {

        String sql = """
            SELECT COUNT(DISTINCT destination_port) FROM network_logs
            WHERE source_ip = ? AND event_time BETWEEN ? AND ?
              AND destination_port IS NOT NULL
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, ip);
            statement.setTimestamp(2, Timestamp.valueOf(from));
            statement.setTimestamp(3, Timestamp.valueOf(to));

            try (ResultSet rs = statement.executeQuery()) {
                rs.next();
                return rs.getInt(1);
            }
        }
    }

    /**
     * One page of records for the log browser, as JSON.
     *
     * @param days            0 = all time, otherwise only the last N days
     * @param onlySuspicious  true = hide normal records
     * @param ipSearch        "" = all IPs, otherwise IPs starting with this text
     */
    public static String getLogsPage(Connection connection, int days, int page,
                                     int pageSize, boolean onlySuspicious,
                                     String ipSearch) throws SQLException {

        // Build the WHERE part from the filters that are switched on
        StringBuilder where = new StringBuilder(" WHERE 1 = 1");

        if (days > 0) {
            where.append(" AND event_time >= NOW() - INTERVAL ? DAY");
        }
        if (onlySuspicious) {
            where.append(" AND is_suspicious = TRUE");
        }
        if (!ipSearch.isEmpty()) {
            where.append(" AND source_ip LIKE ?");
        }

        String countSql = "SELECT COUNT(*) FROM network_logs" + where;

        String rowsSql = """
            SELECT log_id,
                   DATE_FORMAT(event_time, '%Y-%m-%d %H:%i:%s') AS event_time,
                   source_ip, destination_port, protocol, event_type,
                   request_data, bytes_transferred, user_agent,
                   severity, risk_points, is_suspicious, detection_result
            FROM network_logs
            """ + where + " ORDER BY event_time DESC, log_id DESC LIMIT ? OFFSET ?";

        long total;

        try (PreparedStatement statement = connection.prepareStatement(countSql)) {
            setFilters(statement, days, ipSearch);
            try (ResultSet rs = statement.executeQuery()) {
                rs.next();
                total = rs.getLong(1);
            }
        }

        String rows;

        try (PreparedStatement statement = connection.prepareStatement(rowsSql)) {
            int next = setFilters(statement, days, ipSearch);
            statement.setInt(next, pageSize);
            statement.setInt(next + 1, (page - 1) * pageSize);
            try (ResultSet rs = statement.executeQuery()) {
                rows = JsonUtil.resultSetToJson(rs);
            }
        }

        return "{\"logs\":" + rows
                + ",\"total\":" + total
                + ",\"page\":" + page
                + ",\"pageSize\":" + pageSize + "}";
    }

    /** Fills the ? placeholders for the filters. Returns the next free position. */
    private static int setFilters(PreparedStatement statement, int days, String ipSearch)
            throws SQLException {

        int position = 1;

        if (days > 0) {
            statement.setInt(position++, days);
        }
        if (!ipSearch.isEmpty()) {
            statement.setString(position++, ipSearch + "%");
        }

        return position;
    }
}
