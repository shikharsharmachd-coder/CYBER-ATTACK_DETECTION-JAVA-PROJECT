import java.sql.Connection;

/**
 * Rule 11: Attack tool detected.
 * Many hacking tools announce themselves in the User-Agent header
 * (the text that normally says "Chrome" or "Firefox").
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
