import java.sql.Connection;
import java.sql.SQLException;

/**
 * Rule 2: Blacklisted IP detection.
 * Detects any activity from an IP address that has been explicitly blocked
 * by an admin in the system.
 *
 * Configuration (from detection_rules table):
 *   - blacklist: comma-separated list of blocked IP addresses
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 * An IP is considered blacklisted if it appears in the admin-defined blacklist
 * regardless of the type of activity observed.
 */
public class BlacklistRule implements Rule {

    @Override
    public String getCode() {
        return "BLACKLISTED_IP";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection)
            throws SQLException {

        String reason = BlacklistDAO.getReason(connection, log.getSourceIp());

        if (reason == null) {
            return null;   // not on the blacklist
        }

        return "IP is blacklisted" + (reason.isBlank() ? "" : ": " + reason);
    }
}
