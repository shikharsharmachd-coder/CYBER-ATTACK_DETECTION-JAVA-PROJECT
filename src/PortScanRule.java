import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDateTime;

/**
 * Rule 3: Port scan.
 * Before attacking, hackers "knock on every door" - they try many ports
 * (22 SSH, 80 HTTP, 3306 MySQL ...) to see which services are open.
 * A normal user only talks to one or two ports.
 *
 * Default: 10 or more DIFFERENT ports from one IP within 1 minute.
 */
public class PortScanRule implements Rule {

    @Override
    public String getCode() {
        return "PORT_SCAN";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection)
            throws SQLException {

        if (log.getDestinationPort() == null) {
            return null;
        }

        int limit = settings.getThreshold();
        int minutes = settings.getTimeWindow();

        LocalDateTime windowStart = log.getEventTime().minusMinutes(minutes);

        int ports = LogDAO.countDistinctPorts(connection, log.getSourceIp(),
                windowStart, log.getEventTime());

        if (ports >= limit) {
            return ports + " different ports probed in " + minutes + " minute(s)";
        }

        return null;
    }
}
