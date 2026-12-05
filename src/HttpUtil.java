import com.sun.net.httpserver.HttpExchange;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * Helper methods shared by all HTTP handlers: reading requests,
 * sending responses, cookies and the client's IP address.
 */
public class HttpUtil {

    /** Reads the request body as text. Rejects bodies larger than maxBytes. */
    public static String readBody(HttpExchange exchange, int maxBytes) throws IOException {

        try (InputStream in = exchange.getRequestBody()) {

            byte[] data = in.readNBytes(maxBytes + 1);

            if (data.length > maxBytes) {
                throw new IllegalArgumentException(
                        "Request is too large (limit " + (maxBytes / 1024) + " KB)");
            }

            return new String(data, StandardCharsets.UTF_8);
        }
    }

    /** Parses "a=1&b=hello%20world" into a map {a=1, b=hello world}. */
    public static Map<String, String> parseForm(String text) {

        Map<String, String> data = new HashMap<>();

        if (text == null || text.isEmpty()) {
            return data;
        }

        for (String pair : text.split("&")) {

            String[] parts = pair.split("=", 2);

            if (parts.length == 2) {
                data.put(
                        URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                        URLDecoder.decode(parts[1], StandardCharsets.UTF_8)
                );
            }
        }

        return data;
    }

    /** The ?query=part of the URL as a map. */
    public static Map<String, String> getQuery(HttpExchange exchange) {
        return parseForm(exchange.getRequestURI().getRawQuery());
    }

    public static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        send(exchange, status, "application/json; charset=UTF-8",
                json.getBytes(StandardCharsets.UTF_8));
    }

    /** Sends {"error": "..."} with the given status code. */
    public static void sendError(HttpExchange exchange, int status, String message)
            throws IOException {
        sendJson(exchange, status, "{\"error\":" + JsonUtil.quote(message) + "}");
    }

    public static void send(HttpExchange exchange, int status, String contentType, byte[] body)
            throws IOException {

        exchange.getResponseHeaders().set("Content-Type", contentType);
        addSecurityHeaders(exchange);

        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);

        if (body.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        }
    }

    /** Sends the browser to another page (HTTP 302). */
    public static void redirect(HttpExchange exchange, String location) throws IOException {
        exchange.getResponseHeaders().set("Location", location);
        addSecurityHeaders(exchange);
        exchange.sendResponseHeaders(302, -1);
    }

    /**
     * Headers that tell the browser to be stricter:
     *  - nosniff:    do not guess file types
     *  - DENY:       our pages may not be shown inside another site's frame (clickjacking)
     *  - no-store:   do not cache private data
     */
    private static void addSecurityHeaders(HttpExchange exchange) {
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        exchange.getResponseHeaders().set("Referrer-Policy", "same-origin");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
    }

    /** Reads one cookie sent by the browser, or null. */
    public static String getCookie(HttpExchange exchange, String name) {

        String header = exchange.getRequestHeaders().getFirst("Cookie");

        if (header == null) {
            return null;
        }

        for (String cookie : header.split(";")) {
            String[] parts = cookie.trim().split("=", 2);
            if (parts.length == 2 && parts[0].equals(name)) {
                return parts[1];
            }
        }

        return null;
    }

    /** IP address of the computer that sent the request. */
    public static String getClientIp(HttpExchange exchange) {

        String ip = exchange.getRemoteAddress().getAddress().getHostAddress();

        // The same computer shows up as the IPv6 loopback - show it the familiar way
        if (ip.equals("0:0:0:0:0:0:0:1")) {
            return "127.0.0.1";
        }

        return ip;
    }
}
