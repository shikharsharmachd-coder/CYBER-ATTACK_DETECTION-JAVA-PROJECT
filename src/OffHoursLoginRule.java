import java.sql.Connection;

/**
 * Rule 9: Off-hours login.
 * A successful login at 3 AM is unusual for normal staff and can mean a
 * stolen password is being used while nobody is watching.
 *
 * Default: successful login between 00:00 and 04:59 (threshold = 5).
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
