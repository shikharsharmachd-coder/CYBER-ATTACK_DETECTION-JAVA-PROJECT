import java.sql.Connection;

/**
 * Rule 12: Invalid / spoofed IP.
 * Real traffic always comes from a correctly written, usable address.
 * A malformed address (e.g. 300.1.1.1) or one from a reserved range
 * usually means the record was forged ("spoofed").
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
