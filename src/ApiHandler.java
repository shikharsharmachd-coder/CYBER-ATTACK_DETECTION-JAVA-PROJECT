import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.sql.SQLException;

/**
 * Base class for all /api/... handlers.
 *
 * It does the work every API needs, so each handler does not repeat it:
 *   1. checks that the admin is logged in (unless the API is public)
 *   2. blocks POST requests coming from other websites
 *   3. turns errors into proper JSON error responses
 *
 * Child classes only write handleRequest().
 */
public abstract class ApiHandler implements HttpHandler {

    /** Each handler implements its own routes here. */
    protected abstract void handleRequest(HttpExchange exchange,
                                          SessionManager.Session session) throws Exception;

    /** Override and return false for public APIs (like login). */
    protected boolean requiresLogin() {
        return true;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {

        try {
            if (isCrossSitePost(exchange)) {
                HttpUtil.sendError(exchange, 403, "Request from another website was blocked");
                return;
            }

            SessionManager.Session session = SessionManager.getSession(exchange);

            if (requiresLogin() && session == null) {
                HttpUtil.sendError(exchange, 401, "Please log in first");
                return;
            }

            handleRequest(exchange, session);

        } catch (IllegalArgumentException e) {
            // thrown by our own validation code - the message is safe to show
            HttpUtil.sendError(exchange, 400, e.getMessage());

        } catch (SQLException e) {
            System.out.println("Database error: " + e.getMessage());
            HttpUtil.sendError(exchange, 500, "Database error - is MySQL running?");

        } catch (Exception e) {
            e.printStackTrace();
            HttpUtil.sendError(exchange, 500, "Something went wrong on the server");

        } finally {
            exchange.close();
        }
    }

    /**
     * Browsers add an "Origin" header to POST requests. If it does not match
     * our own address, a different website is trying to send the request.
     */
    private boolean isCrossSitePost(HttpExchange exchange) {

        if (!exchange.getRequestMethod().equals("POST")) {
            return false;
        }

        String origin = exchange.getRequestHeaders().getFirst("Origin");
        String host = exchange.getRequestHeaders().getFirst("Host");

        if (origin == null || host == null) {
            return false;   // not sent by a browser form/fetch on another site
        }

        return !origin.equals("http://" + host) && !origin.equals("https://" + host);
    }

    // ---------- small helpers for child classes ----------

    protected static boolean isGet(HttpExchange exchange) {
        return exchange.getRequestMethod().equals("GET");
    }

    protected static boolean isPost(HttpExchange exchange) {
        return exchange.getRequestMethod().equals("POST");
    }

    protected static String path(HttpExchange exchange) {
        return exchange.getRequestURI().getPath();
    }

    protected static void notFound(HttpExchange exchange) throws IOException {
        HttpUtil.sendError(exchange, 404, "API endpoint not found");
    }

    /** Reads an int from text, or throws a friendly error. */
    protected static int parseInt(String text, String fieldName) {
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException | NullPointerException e) {
            throw new IllegalArgumentException(fieldName + " must be a number");
        }
    }
}
