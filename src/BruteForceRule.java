import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDateTime;

/**
 * Rule 1: Brute-force login.
 * Someone guessing passwords produces many failed logins from the same IP.
 *
 * Default: 5 or more failed logins within 10 minutes.
 * The count comes from MySQL, so it survives a server restart, and old
 * failures (outside the time window) are not counted.
 */
/**
 * Rule 1: Brute-force login detection.
 *
 * Detects when an IP address generates a high volume of LOGIN_FAILED events
 * within a short time window, indicating a password-guessing attack.
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of failures required (default: 5)
 *   - time_window: evaluation window in minutes (default: 10)
 *
 * The count is computed from MySQL, so it survives server restarts.
 * Only failures within the time window relative to the current record's
 * timestamp are counted; older failures are excluded.
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class BruteForceRule implements Rule {

    @Override
    public String getCode() {
        return "BRUTE_FORCE";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection)
            throws SQLException {

        if (!log.getEventType().equals("LOGIN_FAILED")) {
            return null;
        }

        int limit = settings.getThreshold();
        int minutes = settings.getTimeWindow();

        LocalDateTime windowStart = log.getEventTime().minusMinutes(minutes);

        int failures = LogDAO.countEvents(connection, log.getSourceIp(),
                "LOGIN_FAILED", windowStart, log.getEventTime());

        if (failures >= limit) {
            return failures + " failed logins in " + minutes + " minutes (limit " + limit + ")";
        }

        return null;
    }
}
