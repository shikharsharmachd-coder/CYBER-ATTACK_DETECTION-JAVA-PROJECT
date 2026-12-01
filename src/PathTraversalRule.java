import java.util.regex.Pattern;

/**
 * Rule 7: Path traversal detection.
 * Detects when an attacker attempts to access files outside the web root
 * by using path traversal sequences (e.g. "../") to climb up the directory
 * tree and read private files on the server.
 *
 * Common path traversal patterns include: "../" to move up one directory level,
 * URL-encoded variants ("%2e%2e" or "%5c"), and direct references to
 * sensitive system files such as /etc/passwd, /etc/shadow, /etc/hosts on
 * Linux, or c:\windows and boot.ini on Windows.
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of pattern matches required (default: 2)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class PathTraversalRule extends PatternRule {

    private static final Pattern[] PATTERNS = {
            regex("\\.\\.[/\\\\]"),                   // ../  or  ..\
            regex("%2e%2e(%2f|%5c|/|\\\\)"),          // URL-encoded ../
            regex("/etc/(passwd|shadow|hosts)"),      // Linux secret files
            regex("c:\\\\windows"),                   // Windows system folder
            regex("boot\\.ini|win\\.ini"),            // Windows system files
    };

    @Override
    public String getCode() {
        return "PATH_TRAVERSAL";
    }

    @Override
    protected Pattern[] getPatterns() {
        return PATTERNS;
    }
}
