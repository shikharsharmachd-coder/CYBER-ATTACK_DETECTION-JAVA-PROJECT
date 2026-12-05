import java.sql.Connection;

/**
 * Quick check that MySQL is reachable with the configured credentials.
 * Run:  java -cp "out;lib/*" TestDatabase
 */
public class TestDatabase {

    public static void main(String[] args) {

        try (Connection connection = DatabaseConnection.getConnection()) {
            System.out.println("MySQL connected: " + connection.getCatalog());
            System.out.println("CyberGuard database is ready!");
        } catch (Exception e) {
            System.out.println("Database connection failed: " + e.getMessage());
        }
    }
}
