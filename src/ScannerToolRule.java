import java.sql.Connection;

/**
 * Rule 11: Scanner tool detection.
 * Detects when a request contains a known hacking tool User-Agent string,
 * indicating that an attacker is using automated scanning or exploitation
 * tools such as sqlmap, nmap, masscan, hydra, or similar.
 *
 * Many hacking tools announce themselves in the User-Agent header
 * (the text that normally says "Chrome" or "Firefox"). The list of known
 * tools includes sqlmap, nikto, nmap, masscan, hydra, gobuster, dirbuster,
 * wpscan, acunetix, nessus, zgrab, and metasploit.
 *
 * Configuration (from detection_rules table):
 *   - threshold: not used for this rule (default: 1)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class ScannerToolRule implements Rule {

    private static final String[] KNOWN_TOOLS = {
            "sqlmap", "nikto", "nmap", "masscan", "hydra", "gobuster",
            "dirbuster", "wpscan", "acunetix", "nessus", "zgrab", "metasploit"
    };

    @Override
    public String getCode() {
        return "SCANNER_TOOL";
    }

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection) {

        if (log.getUserAgent() == null) {
            return null;
        }

        String agent = log.getUserAgent().toLowerCase();

        for (String tool : KNOWN_TOOLS) {
            if (agent.contains(tool)) {
                return "Request sent by the hacking tool \"" + tool + "\"";
            }
        }

        return null;
    }
}
