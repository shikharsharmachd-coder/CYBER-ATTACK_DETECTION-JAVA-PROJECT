import com.sun.net.httpserver.HttpExchange;
import java.sql.Connection;

/**
 * Security alert APIs.
 *
 *   GET  /api/alerts?status=OPEN|RESOLVED|ALL
 *   POST /api/alerts/{id}/resolve
 */
public class AlertHandler extends ApiHandler {

    @Override
    protected void handleRequest(HttpExchange exchange, SessionManager.Session session)
            throws Exception {

        String path = path(exchange);

        if (path.equals("/api/alerts") && isGet(exchange)) {

            String status = HttpUtil.getQuery(exchange)
                    .getOrDefault("status", "ALL").toUpperCase();

            if (!status.equals("OPEN") && !status.equals("RESOLVED") && !status.equals("ALL")) {
                throw new IllegalArgumentException("status must be OPEN, RESOLVED or ALL");
            }

            try (Connection connection = DatabaseConnection.getConnection()) {
                HttpUtil.sendJson(exchange, 200, AlertDAO.getAlerts(connection, status, 300));
            }

        } else if (path.startsWith("/api/alerts/") && path.endsWith("/resolve")
                && isPost(exchange)) {

            // "/api/alerts/42/resolve" -> "42"
            String idText = path.substring("/api/alerts/".length(),
                    path.length() - "/resolve".length());
            int alertId = parseInt(idText, "Alert id");

            try (Connection connection = DatabaseConnection.getConnection()) {

                if (!AlertDAO.resolveAlert(connection, alertId, session.username)) {
                    HttpUtil.sendError(exchange, 404, "Alert not found or already resolved");
                    return;
                }

                HttpUtil.sendJson(exchange, 200, "{\"status\":\"success\"}");
            }

        } else {
            notFound(exchange);
        }
    }
}
