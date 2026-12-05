import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/**
 * Opens JDBC connections to MySQL.
 *
 * Credentials are read from environment variables so that no password
 * is ever written inside the source code:
 *   DB_USER, DB_PASSWORD  (required)
 *   DB_URL                (optional, defaults to the local "cyberguard" database)
 */
public class DatabaseConnection {

    private static final String DEFAULT_URL =
            "jdbc:mysql://localhost:3306/cyberguard";

    public static Connection getConnection() throws SQLException {

        String url = System.getenv("DB_URL");
        String user = System.getenv("DB_USER");
        String password = System.getenv("DB_PASSWORD");

        if (url == null || url.isBlank()) {
            url = DEFAULT_URL;
        }

        if (user == null || password == null) {
            throw new SQLException(
                    "Database credentials are missing. Set DB_USER and DB_PASSWORD.");
        }

        return DriverManager.getConnection(url, user, password);
    }
}
