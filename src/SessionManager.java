import com.sun.net.httpserver.HttpExchange;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Keeps track of logged-in administrators.
 * After a correct login we create a long random "session token" and send it
 * to the browser as an HttpOnly cookie. The browser sends it back with every
 * request, which tells us who is logged in.
 *
 * Security features:
 *   - HttpOnly: JavaScript cannot read the cookie, so an XSS bug cannot steal it
 *   - SameSite=Strict: Other websites cannot make the browser send it (stops CSRF)
 *
 * Session management:
 *   - Sessions expire after 8 hours (SESSION_HOURS = 8)
 *   - Expired sessions are automatically cleaned up on each new session creation
 *   - ConcurrentHashMap is used because many requests run concurrently
 */
public class SessionManager {

    public static final String COOKIE_NAME = "CG_SESSION";
    public static final int SESSION_HOURS = 8;

    private static final long SESSION_MILLIS = SESSION_HOURS * 60L * 60L * 1000L;
    private static final SecureRandom random = new SecureRandom();

    /** Information about one logged-in admin. */
    public static class Session {
        public final String username;
        public final String fullName;
        public final long expiresAt;

        Session(String username, String fullName, long expiresAt) {
            this.username = username;
            this.fullName = fullName;
            this.expiresAt = expiresAt;
        }
    }

    // token -> session.  ConcurrentHashMap because many requests run at the same time.
    private static final Map<String, Session> sessions = new ConcurrentHashMap<>();

    /** Creates a session and returns its token. */
    public static String createSession(String username, String fullName) {

        removeExpiredSessions();

        byte[] bytes = new byte[32];          // 256 random bits - impossible to guess
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        sessions.put(token, new Session(username, fullName,
                System.currentTimeMillis() + SESSION_MILLIS));

        return token;
    }

    /** Returns the session for this request, or null if not logged in. */
    public static Session getSession(HttpExchange exchange) {

        String token = HttpUtil.getCookie(exchange, COOKIE_NAME);

        if (token == null) {
            return null;
        }

        Session session = sessions.get(token);

        if (session == null) {
            return null;
        }

        if (System.currentTimeMillis() > session.expiresAt) {
            sessions.remove(token);
            return null;
        }

        return session;
    }

    public static void endSession(HttpExchange exchange) {
        String token = HttpUtil.getCookie(exchange, COOKIE_NAME);
        if (token != null) {
            sessions.remove(token);
        }
    }

    /** The Set-Cookie header value that logs the browser in. */
    public static String loginCookie(String token) {
        return COOKIE_NAME + "=" + token
                + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" + (SESSION_MILLIS / 1000);
    }

    /** The Set-Cookie header value that deletes the cookie (logout). */
    public static String logoutCookie() {
        return COOKIE_NAME + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0";
    }

    private static void removeExpiredSessions() {
        long now = System.currentTimeMillis();
        sessions.values().removeIf(session -> now > session.expiresAt);
    }
}
