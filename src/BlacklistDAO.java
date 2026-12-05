import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Database access for blocked IP addresses (table: blacklisted_ips).
 */
public class BlacklistDAO {

    /** Returns the reason the IP was blocked, or null if it is not blacklisted. */
    public static String getReason(Connection connection, String ip) throws SQLException {

        String sql = "SELECT reason FROM blacklisted_ips WHERE ip_address = ?";

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, ip);
            try (ResultSet rs = statement.executeQuery()) {
                if (!rs.next()) {
                    return null;
                }
                String reason = rs.getString(1);
                return reason == null ? "" : reason;
            }
        }
    }

    /** Adds an IP to the blacklist (or updates the reason if it is already there). */
    public static void addIp(Connection connection, String ip, String reason, String addedBy)
            throws SQLException {

        String sql = """
            INSERT INTO blacklisted_ips (ip_address, reason, added_by)
            VALUES (?, ?, ?)
            ON DUPLICATE KEY UPDATE reason = VALUES(reason), added_by = VALUES(added_by)
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, ip);
            statement.setString(2, reason);
            statement.setString(3, addedBy);
            statement.executeUpdate();
        }
    }

    /** Removes an IP from the blacklist. Returns false if it was not there. */
    public static boolean removeIp(Connection connection, String ip) throws SQLException {

        String sql = "DELETE FROM blacklisted_ips WHERE ip_address = ?";

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, ip);
            return statement.executeUpdate() > 0;
        }
    }

    public static String getAllAsJson(Connection connection) throws SQLException {

        String sql = """
            SELECT ip_address, reason, added_by,
                   DATE_FORMAT(added_at, '%Y-%m-%d %H:%i:%s') AS added_at
            FROM blacklisted_ips
            ORDER BY added_at DESC
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {
            return JsonUtil.resultSetToJson(rs);
        }
    }
}
