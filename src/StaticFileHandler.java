import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Serves the website files (HTML, CSS, JavaScript) from the "web" folder.
 *
 *   /             -> web/index.html        (public landing page)
 *   /login        -> web/login.html        (public)
 *   /app/...      -> web/app/....html      (admins only - otherwise sent to /login)
 *
 * It also protects itself against path traversal: a request like
 * /../../secret.txt is refused because the final path must stay inside "web".
 */
public class StaticFileHandler implements HttpHandler {

    private final Path webRoot = Paths.get("web").toAbsolutePath().normalize();

    @Override
    public void handle(HttpExchange exchange) throws IOException {

        try {
            if (!exchange.getRequestMethod().equals("GET")) {
                HttpUtil.send(exchange, 405, "text/plain", "Method not allowed".getBytes());
                return;
            }

            String path = exchange.getRequestURI().getPath();
            boolean loggedIn = SessionManager.getSession(exchange) != null;

            // ---- friendly addresses and access control ----
            if (path.equals("/")) {
                path = "/index.html";
            }
            if (path.equals("/app") || path.equals("/app/")) {
                HttpUtil.redirect(exchange, "/app/dashboard");
                return;
            }
            if (path.equals("/login") && loggedIn) {
                HttpUtil.redirect(exchange, "/app/dashboard");   // already logged in
                return;
            }
            if (path.startsWith("/app/") && !loggedIn) {
                HttpUtil.redirect(exchange, "/login");
                return;
            }

            // "/app/logs" -> "/app/logs.html"
            String lastPart = path.substring(path.lastIndexOf('/') + 1);
            if (!lastPart.contains(".")) {
                path = path + ".html";
            }

            // ---- path traversal protection ----
            Path file = webRoot.resolve(path.substring(1)).normalize();

            if (!file.startsWith(webRoot) || !Files.isRegularFile(file)) {
                sendNotFound(exchange);
                return;
            }

            HttpUtil.send(exchange, 200, contentType(file), Files.readAllBytes(file));

        } finally {
            exchange.close();
        }
    }

    private static String contentType(Path file) {
        String name = file.getFileName().toString().toLowerCase();
        if (name.endsWith(".html")) return "text/html; charset=UTF-8";
        if (name.endsWith(".css")) return "text/css; charset=UTF-8";
        if (name.endsWith(".js")) return "application/javascript; charset=UTF-8";
        if (name.endsWith(".csv")) return "text/csv; charset=UTF-8";
        if (name.endsWith(".svg")) return "image/svg+xml";
        if (name.endsWith(".png")) return "image/png";
        if (name.endsWith(".ico")) return "image/x-icon";
        return "application/octet-stream";
    }

    private void sendNotFound(HttpExchange exchange) throws IOException {
        String html = """
            <!DOCTYPE html><html><head><meta charset="UTF-8"><title>Not found</title>
            <link rel="icon" href="/favicon.svg" type="image/svg+xml">
            <link rel="stylesheet" href="/css/base.css"><script src="/js/theme.js"></script></head>
            <body class="center-page"><div class="empty-state">
            <h1>404</h1><p>This page does not exist.</p><a class="btn" href="/">Go home</a>
            </div></body></html>
            """;
        HttpUtil.send(exchange, 404, "text/html; charset=UTF-8",
                html.getBytes(StandardCharsets.UTF_8));
    }
}
