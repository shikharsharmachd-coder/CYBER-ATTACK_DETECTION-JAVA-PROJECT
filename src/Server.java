import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.sql.Connection;
import java.util.concurrent.Executors;

/**
 * Starts the CyberGuard web server.
 *
 * Uses the HTTP server that is built into Java (com.sun.net.httpserver),
 * so no framework is needed. Each address ("context") is handled by its own class.
 *
 * Server configuration:
 *   - Port: 8080 (can be changed by setting the PORT environment variable)
 *   - Address: localhost only (this is a local simulator)
 *   - Thread pool: 10 concurrent requests maximum
 *
 * API endpoints:
 *   - /api/auth/       - Authentication operations
 *   - /api/logs        - Log data retrieval
 *   - /api/alerts      - Security alerts
 *   - /api/ips         - IP address management
 *   - /api/rules       - Detection rules configuration
 *   - /api/reports     - Security reports
 *
 * Website files are served from the "web" folder via StaticFileHandler.
 * The default landing page is http://localhost:8080
 *
 * Database initialization:
 *   - On startup, checks if MySQL is accessible
 *   - If no admin account exists, creates one from ADMIN_USERNAME and
 *     ADMIN_PASSWORD environment variables
 *   - If environment variables are not set, warns the user to run CreateAdmin
 *
 * Usage: java -cp "out;lib/*" Server (Windows)
 *        java -cp "out:lib/*" Server (Mac / Linux)
 */
public class Server {

    private static final int PORT = 8080;

    public static void main(String[] args) throws IOException {

        checkDatabase();

        // Listen only on this computer (localhost) - it is a local simulator.
        HttpServer server = HttpServer.create(new InetSocketAddress("localhost", PORT), 0);

        // ---- JSON APIs ----
        server.createContext("/api/auth/", new AuthHandler());
        server.createContext("/api/logs", new LogHandler());
        server.createContext("/api/alerts", new AlertHandler());
        server.createContext("/api/ips", new IpHandler());
        server.createContext("/api/rules", new RuleHandler());
        server.createContext("/api/reports", new ReportHandler());

        // ---- Website files (everything else) ----
        server.createContext("/", new StaticFileHandler());

        // Handle up to 10 requests at the same time
        server.setExecutor(Executors.newFixedThreadPool(10));
        server.start();

        System.out.println("==========================================");
        System.out.println("  CyberGuard is running");
        System.out.println("  Open  http://localhost:" + PORT);
        System.out.println("==========================================");
    }

    /**
     * Makes sure MySQL works and at least one admin exists.
     * If there is no admin yet, one is created from the ADMIN_USERNAME and
     * ADMIN_PASSWORD environment variables (or use the CreateAdmin tool).
     */
    private static void checkDatabase() {

        try (Connection connection = DatabaseConnection.getConnection()) {

            System.out.println("MySQL connected.");

            if (AdminDAO.countAdmins(connection) > 0) {
                return;
            }

            String username = System.getenv("ADMIN_USERNAME");
            String password = System.getenv("ADMIN_PASSWORD");

            if (username == null || password == null || username.isBlank() || password.isBlank()) {
                System.out.println("WARNING: No administrator account exists yet.");
                System.out.println("         Run:  java -cp \"out;lib/*\" CreateAdmin");
                return;
            }

            String salt = PasswordUtil.generateSalt();
            AdminDAO.createAdmin(connection, username.trim(), "Administrator",
                    PasswordUtil.hashPassword(password, salt), salt);

            System.out.println("Created administrator '" + username.trim()
                    + "' from environment variables.");

        } catch (Exception e) {
            System.out.println("WARNING: Database problem - " + e.getMessage());
            System.out.println("         Did you run database/schema.sql?");
        }
    }
}
