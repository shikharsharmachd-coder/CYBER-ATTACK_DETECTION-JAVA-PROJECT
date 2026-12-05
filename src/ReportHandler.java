import com.sun.net.httpserver.HttpExchange;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.time.LocalDate;
import java.util.Set;

/**
 * Dashboard and report APIs.
 *
 *   GET /api/reports/dashboard
 *   GET /api/reports?days=7          days = 0 (all time), 1, 7, 30 or 90
 *   GET /api/reports/export?days=7   downloads the alerts as a CSV file
 */
public class ReportHandler extends ApiHandler {

    private static final Set<Integer> ALLOWED_DAYS = Set.of(0, 1, 7, 30, 90);

    @Override
    protected void handleRequest(HttpExchange exchange, SessionManager.Session session)
            throws Exception {

        String path = path(exchange);

        if (!isGet(exchange)) {
            notFound(exchange);
            return;
        }

        try (Connection connection = DatabaseConnection.getConnection()) {

            if (path.equals("/api/reports/dashboard")) {
                HttpUtil.sendJson(exchange, 200, ReportDAO.getDashboard(connection));

            } else if (path.equals("/api/reports")) {
                HttpUtil.sendJson(exchange, 200, ReportDAO.getReport(connection, readDays(exchange)));

            } else if (path.equals("/api/reports/export")) {

                String csv = ReportDAO.exportAlertsCsv(connection, readDays(exchange));
                String fileName = "cyberguard-alerts-" + LocalDate.now() + ".csv";

                exchange.getResponseHeaders().set("Content-Disposition",
                        "attachment; filename=\"" + fileName + "\"");
                HttpUtil.send(exchange, 200, "text/csv; charset=UTF-8",
                        csv.getBytes(StandardCharsets.UTF_8));

            } else {
                notFound(exchange);
            }
        }
    }

    private int readDays(HttpExchange exchange) {
        int days = parseInt(HttpUtil.getQuery(exchange).getOrDefault("days", "7"), "days");
        if (!ALLOWED_DAYS.contains(days)) {
            throw new IllegalArgumentException("days must be 0, 1, 7, 30 or 90");
        }
        return days;
    }
}
