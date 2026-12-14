import com.sun.net.httpserver.HttpExchange;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Network activity record APIs.
 *
 * Endpoints:
 *   GET  /api/logs?days=7&page=1&pageSize=25&filter=suspicious&ip=10.0
 *   POST /api/logs          one record from the form
 *   POST /api/logs/upload   a whole CSV file (sent as plain text)
 *
 * Pagination and filtering:
 *   - days: 0 (all), 1, 3, 7, 15, 30, or 90 days of log data. Default 0 = all.
 *   - page: page number (1-100000). Default 1.
 *   - pageSize: number of records per page (10, 25, 50, or 100). Default 25.
 *   - filter: when "suspicious", only show logs that triggered at least one
 *     detection rule.
 *   - ip: filter by source IP address (may contain digits, hex letters, dots,
 *     and colons, max 45 characters).
 *
 * CSV upload limits:
 *   - Maximum 2 MB total file size
 *   - Maximum 2000 rows (excluding header)
 *   - Maximum 15 errors displayed in the response; remaining errors are silently
 *     skipped
 *
 * Threat counting:
 *   - Tracks the number of suspicious logs and counts occurrences of each threat
 *   name detected across all processed records
 *
 * Error handling:
 *   - Invalid filter values throw IllegalArgumentException
 *   - IP search validation: only digits, hex letters, dots, and colons allowed
 *   - CSV rows with invalid fields are skipped and counted as errors
 *   - Database transactions are rolled back on SQL errors
 */
public class LogHandler extends ApiHandler {

    private static final int MAX_CSV_BYTES = 2 * 1024 * 1024;   // 2 MB
    private static final int MAX_CSV_ROWS = 2000;
    private static final int MAX_ERRORS_SHOWN = 15;

    private static final Set<Integer> ALLOWED_DAYS = Set.of(0, 1, 3, 7, 15, 30, 90);
    private static final Set<Integer> ALLOWED_PAGE_SIZES = Set.of(10, 25, 50, 100);

    @Override
    protected void handleRequest(HttpExchange exchange, SessionManager.Session session)
            throws Exception {

        String path = path(exchange);

        if (path.equals("/api/logs") && isGet(exchange)) {
            listLogs(exchange);
        } else if (path.equals("/api/logs") && isPost(exchange)) {
            addOneLog(exchange);
        } else if (path.equals("/api/logs/upload") && isPost(exchange)) {
            uploadCsv(exchange);
        } else {
            notFound(exchange);
        }
    }

    // ------------------------------------------------------------------
    private void listLogs(HttpExchange exchange) throws Exception {

        Map<String, String> query = HttpUtil.getQuery(exchange);

        int days = parseInt(query.getOrDefault("days", "0"), "days");
        int page = parseInt(query.getOrDefault("page", "1"), "page");
        int pageSize = parseInt(query.getOrDefault("pageSize", "25"), "pageSize");
        boolean onlySuspicious = query.getOrDefault("filter", "all").equals("suspicious");
        String ip = query.getOrDefault("ip", "").trim();

        if (!ALLOWED_DAYS.contains(days) || !ALLOWED_PAGE_SIZES.contains(pageSize)
                || page < 1 || page > 100000) {
            throw new IllegalArgumentException("Invalid filter values");
        }

        // An IP search may only contain digits, hex letters, dots and colons
        if (!ip.matches("[0-9a-fA-F.:]{0,45}")) {
            throw new IllegalArgumentException("IP search may only contain digits, '.' and ':'");
        }

        try (Connection connection = DatabaseConnection.getConnection()) {
            HttpUtil.sendJson(exchange, 200,
                    LogDAO.getLogsPage(connection, days, page, pageSize, onlySuspicious, ip));
        }
    }

    // ------------------------------------------------------------------
    private void addOneLog(HttpExchange exchange) throws Exception {

        Map<String, String> form = HttpUtil.parseForm(HttpUtil.readBody(exchange, 8192));

        NetworkLog log = LogValidator.fromFields(form);   // throws 400 if invalid

        try (Connection connection = DatabaseConnection.getConnection()) {

            List<DetectionRule> rules = RuleDAO.getAllRules(connection);
            List<Detection> detections = LogProcessor.process(connection, log, rules);

            StringBuilder json = new StringBuilder("{\"log_id\":" + log.getLogId()
                    + ",\"suspicious\":" + !detections.isEmpty()
                    + ",\"detections\":[");

            for (int i = 0; i < detections.size(); i++) {
                if (i > 0) {
                    json.append(",");
                }
                json.append(detections.get(i).toJson());
            }

            HttpUtil.sendJson(exchange, 200, json.append("]}").toString());
        }
    }

    // ------------------------------------------------------------------
    private void uploadCsv(HttpExchange exchange) throws Exception {

        String text = HttpUtil.readBody(exchange, MAX_CSV_BYTES);
        List<String[]> rows = CsvParser.parse(text);

        if (rows.size() < 2) {
            throw new IllegalArgumentException("The file needs a header row and at least one record");
        }
        if (rows.size() - 1 > MAX_CSV_ROWS) {
            throw new IllegalArgumentException("Too many rows (limit " + MAX_CSV_ROWS + ")");
        }

        String[] header = readHeader(rows.get(0));

        int processed = 0;
        int suspicious = 0;
        List<String> errors = new ArrayList<>();
        int errorCount = 0;
        Map<String, Integer> threatCounts = new LinkedHashMap<>();

        try (Connection connection = DatabaseConnection.getConnection()) {

            // One transaction for the whole file: either every good row is
            // saved, or (if the database fails half way) nothing is.
            connection.setAutoCommit(false);

            try {
                List<DetectionRule> rules = RuleDAO.getAllRules(connection);

                for (int r = 1; r < rows.size(); r++) {

                    Map<String, String> fields = new HashMap<>();
                    String[] values = rows.get(r);

                    for (int c = 0; c < header.length && c < values.length; c++) {
                        if (header[c] != null) {
                            fields.put(header[c], values[c]);
                        }
                    }

                    NetworkLog log;
                    try {
                        log = LogValidator.fromFields(fields);
                    } catch (IllegalArgumentException e) {
                        errorCount++;
                        if (errors.size() < MAX_ERRORS_SHOWN) {
                            errors.add("Row " + (r + 1) + ": " + e.getMessage());
                        }
                        continue;   // skip this row, keep going
                    }

                    List<Detection> detections = LogProcessor.process(connection, log, rules);
                    processed++;

                    if (!detections.isEmpty()) {
                        suspicious++;
                    }
                    for (Detection d : detections) {
                        threatCounts.merge(d.getThreatName(), 1, Integer::sum);
                    }
                }

                connection.commit();

            } catch (SQLException e) {
                connection.rollback();
                throw e;
            }
        }

        // ---- build the JSON summary ----
        StringBuilder json = new StringBuilder("{")
                .append("\"processed\":").append(processed).append(",")
                .append("\"suspicious\":").append(suspicious).append(",")
                .append("\"skipped\":").append(errorCount).append(",")
                .append("\"threats\":{");

        boolean first = true;
        for (Map.Entry<String, Integer> entry : threatCounts.entrySet()) {
            if (!first) {
                json.append(",");
            }
            first = false;
            json.append(JsonUtil.quote(entry.getKey())).append(":").append(entry.getValue());
        }

        json.append("},\"errors\":[");
        for (int i = 0; i < errors.size(); i++) {
            if (i > 0) {
                json.append(",");
            }
            json.append(JsonUtil.quote(errors.get(i)));
        }
        json.append("]}");

        HttpUtil.sendJson(exchange, 200, json.toString());
    }

    /**
     * Reads the header row and converts each column name to our field name.
     * Unknown columns become null and are ignored. A few common alternative
     * names are accepted (e.g. "ip" instead of "source_ip").
     */
    private String[] readHeader(String[] row) {

        Map<String, String> aliases = Map.of(
                "ip", "source_ip",
                "ip_address", "source_ip",
                "port", "destination_port",
                "time", "timestamp",
                "event_time", "timestamp",
                "request", "request_data",
                "bytes", "bytes_transferred"
        );

        Set<String> known = Set.of("timestamp", "source_ip", "destination_port", "protocol",
                "event_type", "request_data", "bytes_transferred", "user_agent");

        String[] header = new String[row.length];
        boolean hasIp = false;
        boolean hasType = false;

        for (int i = 0; i < row.length; i++) {

            String name = row[i].trim().toLowerCase().replace(' ', '_');
            name = aliases.getOrDefault(name, name);

            if (known.contains(name)) {
                header[i] = name;
                hasIp = hasIp || name.equals("source_ip");
                hasType = hasType || name.equals("event_type");
            }
        }

        if (!hasIp || !hasType) {
            throw new IllegalArgumentException(
                    "The first row must be a header with at least source_ip and event_type columns");
        }

        return header;
    }
}
