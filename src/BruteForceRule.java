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
