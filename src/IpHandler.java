import com.sun.net.httpserver.HttpExchange;
import java.sql.Connection;
import java.util.Map;

/**
 * Suspicious IP and blacklist APIs.
 *
 *   GET  /api/ips            suspicious IPs (with risk score) + the blacklist
 *   POST /api/ips/block      ip, reason
 *   POST /api/ips/unblock    ip
 */
public class IpHandler extends ApiHandler {

    @Override
    protected void handleRequest(HttpExchange exchange, SessionManager.Session session)
            throws Exception {

        String path = path(exchange);

        if (path.equals("/api/ips") && isGet(exchange)) {

            try (Connection connection = DatabaseConnection.getConnection()) {
                String json = "{\"suspicious\":" + IpDAO.getSuspiciousIps(connection, 200)
                        + ",\"blacklist\":" + BlacklistDAO.getAllAsJson(connection) + "}";
                HttpUtil.sendJson(exchange, 200, json);
            }

        } else if (path.equals("/api/ips/block") && isPost(exchange)) {

            Map<String, String> form = HttpUtil.parseForm(HttpUtil.readBody(exchange, 2048));
            String ip = form.getOrDefault("ip", "").trim();
            String reason = form.getOrDefault("reason", "").trim();

            if (!IpValidator.isValid(ip)) {
                throw new IllegalArgumentException("Enter a valid IP address");
            }
            if (reason.length() > 255) {
                throw new IllegalArgumentException("Reason is too long (255 characters max)");
            }

            try (Connection connection = DatabaseConnection.getConnection()) {
                BlacklistDAO.addIp(connection, ip,
                        reason.isEmpty() ? "Blocked by administrator" : reason,
                        session.username);
                HttpUtil.sendJson(exchange, 200, "{\"status\":\"success\"}");
            }

        } else if (path.equals("/api/ips/unblock") && isPost(exchange)) {

            Map<String, String> form = HttpUtil.parseForm(HttpUtil.readBody(exchange, 2048));
            String ip = form.getOrDefault("ip", "").trim();

            try (Connection connection = DatabaseConnection.getConnection()) {
                if (!BlacklistDAO.removeIp(connection, ip)) {
                    HttpUtil.sendError(exchange, 404, "That IP is not on the blacklist");
                    return;
                }
                HttpUtil.sendJson(exchange, 200, "{\"status\":\"success\"}");
            }

        } else {
            notFound(exchange);
        }
    }
}
