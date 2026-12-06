import java.sql.Connection;

/**
 * Rule 12: Invalid / spoofed IP detection.
 * Detects when the source IP address in a network log entry is malformed
 * (incorrectly written) or belongs to a reserved range, which usually indicates
 * that the record was forged ("spoofed") by an attacker.
 *
 * Real traffic always comes from a correctly written, usable IP address.
 * A malformed address (e.g. 300.1.1.1) or one from a reserved range
 * (such as private 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or loopback
 * 127.0.0.1) usually means the record was forged ("spoofed").
 *
 * Configuration (from detection_rules table):
 *   - threshold: not used for this rule (default: 1)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class InvalidIpRule implements Rule {

    @Override
    public String getCode() {
        return "INVALID_IP";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection) {

        String ip = log.getSourceIp();

        if (!IpValidator.isValid(ip)) {
            return "\"" + ip + "\" is not a valid IP address";
        }

        if (IpValidator.isReserved(ip)) {
            return ip + " belongs to a reserved range and cannot be a real source";
        }

        return null;
    }
}
