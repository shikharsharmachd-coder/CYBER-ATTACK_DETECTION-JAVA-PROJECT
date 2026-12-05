import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDateTime;

/**
 * Rule 4: DoS / request flood.
 * A denial-of-service attack sends so many requests that the server
 * slows down or crashes for everyone else.
 *
 * Default: 60 or more events (of any type) from one IP within 1 minute.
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
