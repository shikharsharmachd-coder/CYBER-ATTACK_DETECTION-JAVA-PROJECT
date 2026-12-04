import java.sql.Connection;

/**
 * Rule 10: Data exfiltration detection.
 * Detects when an attacker copies or transfers large amounts of data out of
 * the system after gaining unauthorized access. A single transfer that is
 * much bigger than normal is a warning sign of data exfiltration.
 *
 * After breaking in, attackers copy (steal) large amounts of data out. A
 * single transfer that is much bigger than normal is a warning sign.
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum data size in MB required to trigger (default: 50)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class DataExfiltrationRule implements Rule {

    private static final long BYTES_PER_MB = 1024L * 1024L;

    @Override
    public String getCode() {
        return "DATA_EXFILTRATION";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection) {

        long limitBytes = settings.getThreshold() * BYTES_PER_MB;

        if (log.getBytesTransferred() >= limitBytes) {
            long megabytes = log.getBytesTransferred() / BYTES_PER_MB;
            return megabytes + " MB transferred in one event (limit "
                    + settings.getThreshold() + " MB)";
        }

        return null;
    }
}
