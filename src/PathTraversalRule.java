import java.util.regex.Pattern;

/**
 * Rule 7: Path traversal.
 * The attacker uses "../" to climb out of the web folder and read
 * private files on the server, e.g. /download?file=../../etc/passwd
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
