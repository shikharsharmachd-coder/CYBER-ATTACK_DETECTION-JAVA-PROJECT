import com.sun.net.httpserver.HttpExchange;
import java.sql.Connection;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Detection rule settings APIs.
 *
 *   GET  /api/rules
 *   POST /api/rules/update   rule_code, enabled, severity, risk_points, threshold_value, time_window
 */
public class RuleHandler extends ApiHandler {

    private static final Set<String> SEVERITIES = Set.of("LOW", "MEDIUM", "HIGH", "CRITICAL");

    @Override
    protected void handleRequest(HttpExchange exchange, SessionManager.Session session)
            throws Exception {

        String path = path(exchange);

        if (path.equals("/api/rules") && isGet(exchange)) {

            try (Connection connection = DatabaseConnection.getConnection()) {

                List<DetectionRule> rules = RuleDAO.getAllRules(connection);
                StringBuilder json = new StringBuilder("[");

                for (int i = 0; i < rules.size(); i++) {
                    if (i > 0) {
                        json.append(",");
                    }
                    json.append(rules.get(i).toJson());
                }

                HttpUtil.sendJson(exchange, 200, json.append("]").toString());
            }

        } else if (path.equals("/api/rules/update") && isPost(exchange)) {
            updateRule(exchange);

        } else {
            notFound(exchange);
        }
    }

    private void updateRule(HttpExchange exchange) throws Exception {

        Map<String, String> form = HttpUtil.parseForm(HttpUtil.readBody(exchange, 2048));

        String code = form.getOrDefault("rule_code", "");
        boolean enabled = form.getOrDefault("enabled", "false").equals("true");
        String severity = form.getOrDefault("severity", "").toUpperCase();
        int points = parseInt(form.get("risk_points"), "Risk points");

        if (!SEVERITIES.contains(severity)) {
            throw new IllegalArgumentException("Severity must be LOW, MEDIUM, HIGH or CRITICAL");
        }
        if (points < 0 || points > 100) {
            throw new IllegalArgumentException("Risk points must be between 0 and 100");
        }

        try (Connection connection = DatabaseConnection.getConnection()) {

            DetectionRule current = RuleDAO.findRule(connection, code);

            if (current == null) {
                HttpUtil.sendError(exchange, 404, "Unknown rule");
                return;
            }

            // Only rules that HAVE a threshold / window may change them.
            Integer threshold = null;
            Integer window = null;

            if (current.getThreshold() != null) {
                threshold = parseInt(form.get("threshold_value"), "Threshold");
                int max = code.equals("OFF_HOURS_LOGIN") ? 23 : 100000;
                if (threshold < 1 || threshold > max) {
                    throw new IllegalArgumentException("Threshold must be between 1 and " + max);
                }
            }

            if (current.getTimeWindow() != null) {
                window = parseInt(form.get("time_window"), "Time window");
                if (window < 1 || window > 1440) {
                    throw new IllegalArgumentException("Time window must be 1 to 1440 minutes");
                }
            }

            RuleDAO.updateRule(connection, code, enabled, severity, points, threshold, window);
            HttpUtil.sendJson(exchange, 200, "{\"status\":\"success\"}");
        }
    }
}
