import java.sql.Connection;
import java.sql.SQLException;

/**
 * Rule 2: Blacklisted IP.
 * Any activity at all from an IP the admin has blocked is suspicious.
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
