import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.sql.Connection;
import java.util.concurrent.Executors;

/**
 * Starts the CyberGuard web server.
 *
 * It uses the HTTP server that is built into Java (com.sun.net.httpserver),
 * so no framework is needed. Each address ("context") is handled by its own class.
 *
 * Run:  java -cp "out;lib/*" Server      (Windows)
 *       java -cp "out:lib/*" Server      (Mac / Linux)
 */
public class Server {

    public static void main(String[] args) throws IOException {

        checkDatabase();

        // On a hosting site (Render) the PORT variable is set: listen on all addresses.
        // On a laptop it is not set: listen only on this computer (localhost:8080).
        String portVariable = System.getenv("PORT");
        HttpServer server;
        int port;
        if (portVariable != null && !portVariable.isBlank()) {
            port = Integer.parseInt(portVariable.trim());
            server = HttpServer.create(new InetSocketAddress(port), 0);
        } else {
            port = 8080;
            server = HttpServer.create(new InetSocketAddress("localhost", port), 0);
        }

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
        System.out.println("  Open  http://localhost:" + port);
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
