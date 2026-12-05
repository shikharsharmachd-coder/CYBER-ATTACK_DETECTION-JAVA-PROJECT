import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Suspicious IP addresses and their risk scores.
 *
 * Risk score of an IP = sum of the risk points of all its records.
 * The level (LOW / MEDIUM / HIGH / CRITICAL) is decided in Java by RiskLevel.
 */
public class IpDAO {

    public static String getSuspiciousIps(Connection connection, int limit)
            throws SQLException {

        String sql = """
            SELECT l.source_ip,
                   COUNT(*)                         AS total_events,
                   SUM(l.is_suspicious)             AS suspicious_events,
                   SUM(l.risk_points)               AS risk_score,
                   DATE_FORMAT(MIN(l.event_time), '%Y-%m-%d %H:%i:%s') AS first_seen,
                   DATE_FORMAT(MAX(l.event_time), '%Y-%m-%d %H:%i:%s') AS last_seen,
                   (SELECT COUNT(*) FROM alerts a
                     WHERE a.ip_address = l.source_ip AND a.status = 'OPEN') AS open_alerts,
                   (SELECT GROUP_CONCAT(DISTINCT a.threat_type SEPARATOR ', ')
                      FROM alerts a WHERE a.ip_address = l.source_ip)       AS threats,
                   (b.ip_address IS NOT NULL)        AS blacklisted
            FROM network_logs l
            LEFT JOIN blacklisted_ips b ON b.ip_address = l.source_ip
            GROUP BY l.source_ip, b.ip_address
            HAVING suspicious_events > 0
            ORDER BY risk_score DESC
            LIMIT ?
            """;

        StringBuilder json = new StringBuilder("[");

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setInt(1, limit);

            try (ResultSet rs = statement.executeQuery()) {

                boolean first = true;

                while (rs.next()) {

                    if (!first) {
                        json.append(",");
                    }
                    first = false;

                    int score = rs.getInt("risk_score");

                    json.append("{")
                        .append("\"ip_address\":").append(JsonUtil.quote(rs.getString("source_ip"))).append(",")
                        .append("\"total_events\":").append(rs.getInt("total_events")).append(",")
                        .append("\"suspicious_events\":").append(rs.getInt("suspicious_events")).append(",")
                        .append("\"risk_score\":").append(score).append(",")
                        .append("\"risk_level\":").append(JsonUtil.quote(RiskLevel.fromScore(score))).append(",")
                        .append("\"open_alerts\":").append(rs.getInt("open_alerts")).append(",")
                        .append("\"threats\":").append(JsonUtil.quote(rs.getString("threats"))).append(",")
                        .append("\"first_seen\":").append(JsonUtil.quote(rs.getString("first_seen"))).append(",")
                        .append("\"last_seen\":").append(JsonUtil.quote(rs.getString("last_seen"))).append(",")
                        .append("\"blacklisted\":").append(rs.getBoolean("blacklisted"))
                        .append("}");
                }
            }
        }

        return json.append("]").toString();
    }
}
