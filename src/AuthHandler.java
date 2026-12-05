import com.sun.net.httpserver.HttpExchange;
import java.sql.Connection;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

/**
 * Administrator login, logout and session APIs.
 *
 *   POST /api/auth/login     username + password  -> sets the session cookie
 *   POST /api/auth/logout
 *   GET  /api/auth/session   who is logged in?
 *   GET  /api/auth/history   admin login history
 */
public class AuthHandler extends ApiHandler {

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final int LOCK_MINUTES = 15;

    // Used to make a wrong USERNAME take as long as a wrong PASSWORD,
    // so an attacker cannot find real usernames by timing the response.
    private static final String DUMMY_SALT = PasswordUtil.generateSalt();

    @Override
    protected boolean requiresLogin() {
        return false;   // login must work before you are logged in; we check per route below
    }

    @Override
    protected void handleRequest(HttpExchange exchange, SessionManager.Session session)
            throws Exception {

        String path = path(exchange);

        if (path.equals("/api/auth/login") && isPost(exchange)) {
            login(exchange);

        } else if (path.equals("/api/auth/logout") && isPost(exchange)) {
            SessionManager.endSession(exchange);
            exchange.getResponseHeaders().add("Set-Cookie", SessionManager.logoutCookie());
            HttpUtil.sendJson(exchange, 200, "{\"status\":\"success\"}");

        } else if (path.equals("/api/auth/session") && isGet(exchange)) {
            if (session == null) {
                HttpUtil.sendError(exchange, 401, "Not logged in");
                return;
            }
            HttpUtil.sendJson(exchange, 200, "{"
                    + "\"username\":" + JsonUtil.quote(session.username) + ","
                    + "\"full_name\":" + JsonUtil.quote(session.fullName) + "}");

        } else if (path.equals("/api/auth/history") && isGet(exchange)) {
            if (session == null) {
                HttpUtil.sendError(exchange, 401, "Please log in first");
                return;
            }
            try (Connection connection = DatabaseConnection.getConnection()) {
                HttpUtil.sendJson(exchange, 200, AdminDAO.getLoginHistory(connection, 50));
            }

        } else {
            notFound(exchange);
        }
    }

    private void login(HttpExchange exchange) throws Exception {

        Map<String, String> form = HttpUtil.parseForm(HttpUtil.readBody(exchange, 4096));

        String username = form.getOrDefault("username", "").trim();
        String password = form.getOrDefault("password", "");
        String ip = HttpUtil.getClientIp(exchange);

        if (username.isEmpty() || password.isEmpty()) {
            HttpUtil.sendError(exchange, 400, "Enter your username and password");
            return;
        }

        try (Connection connection = DatabaseConnection.getConnection()) {

            Admin admin = AdminDAO.findByUsername(connection, username);

            // ---- 1. unknown username ----
            if (admin == null) {
                PasswordUtil.hashPassword(password, DUMMY_SALT);   // same delay as a real check
                recordAttempt(connection, exchange, username, ip, false, "Unknown username");
                HttpUtil.sendError(exchange, 401, "Invalid username or password");
                return;
            }

            // ---- 2. account is locked ----
            if (admin.isLocked()) {
                long minutes = Math.max(1, ChronoUnit.MINUTES.between(
                        LocalDateTime.now(), admin.getLockedUntil()) + 1);
                recordAttempt(connection, exchange, username, ip, false, "Account locked");
                HttpUtil.sendError(exchange, 423,
                        "Too many failed attempts. Try again in " + minutes + " minute(s).");
                return;
            }

            // ---- 3. wrong password ----
            if (!PasswordUtil.verifyPassword(password, admin.getSalt(), admin.getPasswordHash())) {

                int failures = admin.getFailedAttempts() + 1;

                if (failures >= MAX_FAILED_ATTEMPTS) {
                    AdminDAO.saveFailedAttempt(connection, admin.getAdminId(), 0,
                            LocalDateTime.now().plusMinutes(LOCK_MINUTES));
                    recordAttempt(connection, exchange, username, ip, false,
                            "Wrong password - account locked");
                    HttpUtil.sendError(exchange, 423, "Too many failed attempts. Account locked for "
                            + LOCK_MINUTES + " minutes.");
                    return;
                }

                AdminDAO.saveFailedAttempt(connection, admin.getAdminId(), failures, null);
                recordAttempt(connection, exchange, username, ip, false, "Wrong password");

                int left = MAX_FAILED_ATTEMPTS - failures;
                HttpUtil.sendError(exchange, 401, "Invalid username or password. "
                        + left + " attempt(s) left before the account is locked.");
                return;
            }

            // ---- 4. success ----
            AdminDAO.saveSuccessfulLogin(connection, admin.getAdminId());
            recordAttempt(connection, exchange, username, ip, true, "Login successful");

            String token = SessionManager.createSession(admin.getUsername(), admin.getFullName());
            exchange.getResponseHeaders().add("Set-Cookie", SessionManager.loginCookie(token));

            HttpUtil.sendJson(exchange, 200, "{"
                    + "\"status\":\"success\","
                    + "\"full_name\":" + JsonUtil.quote(admin.getFullName()) + "}");
        }
    }

    /**
     * Saves the attempt in the login history AND sends it through the
     * detection engine like any other network event. So someone guessing
     * the admin password is caught by our own Brute-force rule, and a
     * username like  admin' OR 1=1--  is caught by the SQL injection rule.
     */
    private void recordAttempt(Connection connection, HttpExchange exchange, String username,
                               String ip, boolean success, String message) throws Exception {

        AdminDAO.saveLoginHistory(connection, username, ip, success, message);

        String userAgent = exchange.getRequestHeaders().getFirst("User-Agent");
        if (userAgent != null && userAgent.length() > 255) {
            userAgent = userAgent.substring(0, 255);
        }

        String request = "POST /api/auth/login username=" + username;
        if (request.length() > 1000) {
            request = request.substring(0, 1000);
        }

        NetworkLog log = new NetworkLog(
                LocalDateTime.now().withNano(0),
                ip,
                exchange.getLocalAddress().getPort(),
                "HTTP",
                success ? "LOGIN_SUCCESS" : "LOGIN_FAILED",
                request,
                0,
                userAgent
        );

        List<DetectionRule> rules = RuleDAO.getAllRules(connection);
        LogProcessor.process(connection, log, rules);
    }
}
