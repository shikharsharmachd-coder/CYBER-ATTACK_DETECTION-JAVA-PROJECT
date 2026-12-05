/**
 * Checks IP addresses.
 *
 * isValid()     - is the text a correctly written IPv4 or IPv6 address?
 * isReserved()  - is it an IPv4 address that should never appear as a real
 *                 source on a network (often a sign of spoofing)?
 */
public class IpValidator {

    public static boolean isValid(String ip) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        if (ip.contains(":")) {
            return isValidIpv6(ip);
        }
        return isValidIpv4(ip);
    }

    /** IPv4 = exactly 4 numbers from 0 to 255 separated by dots, e.g. 192.168.1.10 */
    public static boolean isValidIpv4(String ip) {

        String[] parts = ip.split("\\.", -1);

        if (parts.length != 4) {
            return false;
        }

        for (String part : parts) {

            // each part: 1 to 3 digits only
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            for (char c : part.toCharArray()) {
                if (!Character.isDigit(c)) {
                    return false;
                }
            }

            // no leading zeros like "01" (an old trick to confuse filters)
            if (part.length() > 1 && part.charAt(0) == '0') {
                return false;
            }

            if (Integer.parseInt(part) > 255) {
                return false;
            }
        }

        return true;
    }

    /** A simple IPv6 check: hex digits and colons, at most one "::". */
    private static boolean isValidIpv6(String ip) {

        if (ip.length() > 39 || !ip.matches("[0-9a-fA-F:]+")) {
            return false;
        }
        if (ip.indexOf("::") != ip.lastIndexOf("::")) {
            return false;
        }

        String[] groups = ip.split(":", -1);
        return groups.length >= 3 && groups.length <= 8;
    }

    /**
     * Reserved IPv4 ranges that should not send real traffic:
     *   0.x.x.x            "this network" - invalid as a source
     *   224.x - 239.x      multicast - a group address, not a single computer
     *   240.x - 255.x      reserved for future use / broadcast
     */
    public static boolean isReserved(String ip) {

        if (!isValidIpv4(ip)) {
            return false;
        }

        int firstPart = Integer.parseInt(ip.substring(0, ip.indexOf('.')));

        return firstPart == 0 || firstPart >= 224;
    }
}
