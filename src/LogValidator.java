import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Map;
import java.util.List;

/**
 * Turns raw input (from the form or from one CSV row) into a NetworkLog.
 * Both the form and the CSV upload use this same class, so the rules for
 * "what is a valid record" live in exactly one place.
 *
 * Validates all fields including source IP, event type, protocol, request data,
 * user agent, destination port, bytes transferred, and timestamp.
 *
 * Throws IllegalArgumentException with a friendly message when a field is wrong.
 *
 * Accepted time formats:
 *   (empty)              -> current time
 *   2026-12-05 14:30:00  -> that exact time
 *   2026-12-05T14:30     -> same (this is what an HTML date-time input sends)
 *   02:15                -> today at 02:15 (yesterday if that is still in the future)
 *
 * Validation rules:
 *   - Source IP is required and must not exceed 45 characters
 *   - Event type must be one of: LOGIN_SUCCESS, LOGIN_FAILED, WEB_REQUEST,
 *     CONNECTION, FILE_TRANSFER
 *   - Protocol must be one of: TCP, UDP, HTTP, HTTPS, SSH, FTP, ICMP
 *   - Request data must not exceed 1000 characters
 *   - User agent must not exceed 255 characters
 *   - Port must be between 0 and 65535
 *   - Bytes transferred must be a whole number (negative values rejected)
 *   - Timestamp cannot be more than 5 minutes in the future
 *   - Invalid timestamps throw IllegalArgumentException
 */
public class LogValidator {

    public static final List<String> EVENT_TYPES = List.of(
            "LOGIN_SUCCESS", "LOGIN_FAILED", "WEB_REQUEST", "CONNECTION", "FILE_TRANSFER"
    );

    public static final List<String> PROTOCOLS = List.of(
            "TCP", "UDP", "HTTP", "HTTPS", "SSH", "FTP", "ICMP"
    );

    private static final DateTimeFormatter DATE_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm[:ss]");

    private static final DateTimeFormatter TIME_ONLY =
            DateTimeFormatter.ofPattern("HH:mm[:ss]");

    public static NetworkLog fromFields(Map<String, String> fields) {

        String ip = value(fields, "source_ip");
        String eventType = value(fields, "event_type").toUpperCase();
        String protocol = value(fields, "protocol").toUpperCase();
        String request = value(fields, "request_data");
        String userAgent = value(fields, "user_agent");

        // ---- required fields ----
        if (ip.isEmpty()) {
            throw new IllegalArgumentException("Source IP is required");
        }
        if (ip.length() > 45) {
            throw new IllegalArgumentException("Source IP is too long");
        }
        if (!EVENT_TYPES.contains(eventType)) {
            throw new IllegalArgumentException("Event type must be one of " + EVENT_TYPES);
        }

        // ---- optional fields ----
        if (protocol.isEmpty()) {
            protocol = "TCP";
        }
        if (!PROTOCOLS.contains(protocol)) {
            throw new IllegalArgumentException("Protocol must be one of " + PROTOCOLS);
        }
        if (request.length() > 1000) {
            throw new IllegalArgumentException("Request data is longer than 1000 characters");
        }
        if (userAgent.length() > 255) {
            throw new IllegalArgumentException("User agent is longer than 255 characters");
        }

        Integer port = parsePort(value(fields, "destination_port"));
        long bytes = parseBytes(value(fields, "bytes_transferred"));
        LocalDateTime time = parseTime(value(fields, "timestamp"));

        // Note: we do NOT reject a badly formed IP here. Storing it lets the
        // "Invalid / spoofed IP" rule detect and report it.
        return new NetworkLog(time, ip, port, protocol, eventType,
                request.isEmpty() ? null : request,
                bytes,
                userAgent.isEmpty() ? null : userAgent);
    }

    private static String value(Map<String, String> fields, String key) {
        String v = fields.get(key);
        return v == null ? "" : v.trim();
    }

    private static Integer parsePort(String text) {
        if (text.isEmpty()) {
            return null;
        }
        try {
            int port = Integer.parseInt(text);
            if (port < 0 || port > 65535) {
                throw new IllegalArgumentException("Port must be between 0 and 65535");
            }
            return port;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Port must be a number");
        }
    }

    private static long parseBytes(String text) {
        if (text.isEmpty()) {
            return 0;
        }
        try {
            long bytes = Long.parseLong(text);
            if (bytes < 0) {
                throw new IllegalArgumentException("Bytes transferred cannot be negative");
            }
            return bytes;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Bytes transferred must be a whole number");
        }
    }

    /**
     * Accepted time formats:
     *   (empty)              -> now
     *   2026-12-05 14:30:00  -> that exact time
     *   2026-12-05T14:30     -> same (this is what an HTML date-time input sends)
     *   02:15                -> today at 02:15 (yesterday if that is still in the future)
     */
    private static LocalDateTime parseTime(String text) {

        if (text.isEmpty()) {
            return LocalDateTime.now().withNano(0);
        }

        text = text.replace('T', ' ');
        LocalDateTime time;

        try {
            if (text.length() <= 8) {
                time = LocalDate.now().atTime(LocalTime.parse(text, TIME_ONLY));
                // "10:15" typed at 09:00 means yesterday 10:15, not the future
                if (time.isAfter(LocalDateTime.now())) {
                    time = time.minusDays(1);
                }
            } else {
                time = LocalDateTime.parse(text, DATE_TIME);
            }
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException(
                    "Timestamp must look like 2026-12-05 14:30:00 or 14:30");
        }

        if (time.isAfter(LocalDateTime.now().plusMinutes(5))) {
            throw new IllegalArgumentException("Timestamp cannot be in the future");
        }

        return time;
    }
}
