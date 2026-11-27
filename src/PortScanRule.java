import java.sql.Connection;
import java.sql.SQLException;
import java.time.LocalDateTime;

/**
 * Rule 3: Port scan detection.
 * Detects when an IP address probes many different ports within a short
 * time window, indicating reconnaissance activity before an attack.
 *
 * Normal users typically interact with only one or two ports, while
 * attackers "knock on every door" trying common services (22 SSH, 80 HTTP,
 * 3306 MySQL, etc.).
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of different ports required (default: 10)
 *   - time_window: evaluation window in minutes (default: 1)
 *
 * The count of distinct probed ports is computed from MySQL, so it survives
 * server restarts. Only ports within the time window relative to the current
 * record's timestamp are counted; older probes are excluded.
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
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
