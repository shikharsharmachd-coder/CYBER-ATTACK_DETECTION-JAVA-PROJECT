import java.sql.Connection;

/**
 * Rule 9: Off-hours login detection.
 * Detects when a successful login occurs outside normal working hours, which
 * can indicate that a stolen password is being used while nobody is watching.
 *
 * A successful login at 3 AM is unusual for normal staff and can mean a
 * stolen password is being used while nobody is watching.
 *
 * Configuration (from detection_rules table):
 *   - threshold: the end hour threshold (default: 5, meaning logins after
 *     hour 5 (i.e. 00:00-04:59) are flagged as off-hours)
 *
 * Returns a descriptive message on match, or null if the rule does not apply
 * (e.g. if the event type is not LOGIN_SUCCESS).
 */
public class OffHoursLoginRule implements Rule {

    @Override
    public String getCode() {
        return "OFF_HOURS_LOGIN";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection) {

        if (!log.getEventType().equals("LOGIN_SUCCESS")) {
            return null;
        }

        int hour = log.getEventTime().getHour();
        int endHour = settings.getThreshold();

        if (hour < endHour) {
            return String.format("Login at %02d:%02d, outside working hours (00:00-%02d:00)",
                    hour, log.getEventTime().getMinute(), endHour);
        }

        return null;
    }
}
