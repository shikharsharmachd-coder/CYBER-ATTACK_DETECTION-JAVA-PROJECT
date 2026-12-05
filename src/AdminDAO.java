import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDateTime;

/**
 * Database access for administrators (tables: admins, admin_login_history).
 */
public class AdminDAO {

    /** Finds an admin by username, or returns null if there is no such admin. */
    public static Admin findByUsername(Connection connection, String username)
            throws SQLException {

        String sql = """
            SELECT admin_id, username, full_name, password_hash, salt,
                   failed_attempts, locked_until
            FROM admins
            WHERE username = ?
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setString(1, username);

            try (ResultSet rs = statement.executeQuery()) {

                if (!rs.next()) {
                    return null;
                }

                Timestamp locked = rs.getTimestamp("locked_until");

                return new Admin(
                        rs.getInt("admin_id"),
                        rs.getString("username"),
                        rs.getString("full_name"),
                        rs.getString("password_hash"),
                        rs.getString("salt"),
                        rs.getInt("failed_attempts"),
                        locked == null ? null : locked.toLocalDateTime()
                );
            }
        }
    }

    /** Creates a new admin. The password must already be hashed. */
    public static void createAdmin(Connection connection, String username, String fullName,
                                   String passwordHash, String salt) throws SQLException {

        String sql = """
            INSERT INTO admins (username, full_name, password_hash, salt)
            VALUES (?, ?, ?, ?)
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, username);
            statement.setString(2, fullName);
            statement.setString(3, passwordHash);
            statement.setString(4, salt);
            statement.executeUpdate();
        }
    }

    public static int countAdmins(Connection connection) throws SQLException {
        try (PreparedStatement statement =
                     connection.prepareStatement("SELECT COUNT(*) FROM admins");
             ResultSet rs = statement.executeQuery()) {
            rs.next();
            return rs.getInt(1);
        }
    }

    /**
     * Saves a wrong-password attempt.
     * lockUntil = null means "do not lock yet".
     */
    public static void saveFailedAttempt(Connection connection, int adminId,
                                         int failedAttempts, LocalDateTime lockUntil)
            throws SQLException {

        String sql = "UPDATE admins SET failed_attempts = ?, locked_until = ? WHERE admin_id = ?";

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setInt(1, failedAttempts);
            statement.setTimestamp(2, lockUntil == null ? null : Timestamp.valueOf(lockUntil));
            statement.setInt(3, adminId);
            statement.executeUpdate();
        }
    }

    /** Resets the failure counter and records the login time. */
    public static void saveSuccessfulLogin(Connection connection, int adminId)
            throws SQLException {

        String sql = """
            UPDATE admins
            SET failed_attempts = 0, locked_until = NULL, last_login = NOW()
            WHERE admin_id = ?
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setInt(1, adminId);
            statement.executeUpdate();
        }
    }

    /** Writes one row into the admin login history. */
    public static void saveLoginHistory(Connection connection, String username, String ip,
                                        boolean success, String message) throws SQLException {

        String sql = """
            INSERT INTO admin_login_history (username, ip_address, success, message)
            VALUES (?, ?, ?, ?)
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, username.length() > 50 ? username.substring(0, 50) : username);
            statement.setString(2, ip);
            statement.setBoolean(3, success);
            statement.setString(4, message);
            statement.executeUpdate();
        }
    }

    public static String getLoginHistory(Connection connection, int limit) throws SQLException {

        String sql = """
            SELECT history_id, username, ip_address, success, message,
                   DATE_FORMAT(attempted_at, '%Y-%m-%d %H:%i:%s') AS attempted_at
            FROM admin_login_history
            ORDER BY history_id DESC
            LIMIT ?
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setInt(1, limit);
            try (ResultSet rs = statement.executeQuery()) {
                return JsonUtil.resultSetToJson(rs);
            }
        }
    }
}
