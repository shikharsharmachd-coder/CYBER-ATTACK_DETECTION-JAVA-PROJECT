import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDateTime;

/**
 * Rule 4: DoS / request flood detection.
 * Detects when an IP address sends a high volume of events (requests) within
 * a short time window, indicating a denial-of-service attack.
 *
 * A denial-of-service attack sends so many requests that the server slows
 * down or crashes for everyone else.
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of events required (default: 60)
 *   - time_window: evaluation window in minutes (default: 1)
 *
 * The count of events is computed from MySQL, so it survives server restarts.
 * Only events within the time window relative to the current record's timestamp
 * are counted; older events are excluded.
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class DosFloodRule implements Rule {

    @Override
    public String getCode() {
        return "DOS_FLOOD";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection)
            throws SQLException {

        int limit = settings.getThreshold();
        int minutes = settings.getTimeWindow();

        LocalDateTime windowStart = log.getEventTime().minusMinutes(minutes);

        // null event type = count every kind of event
        int events = LogDAO.countEvents(connection, log.getSourceIp(),
                null, windowStart, log.getEventTime());

        if (events >= limit) {
            return events + " events in " + minutes + " minute(s) (limit " + limit + ")";
        }

        return null;
    }
}
