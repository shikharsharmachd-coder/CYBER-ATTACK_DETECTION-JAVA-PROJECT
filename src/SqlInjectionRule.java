import java.util.regex.Pattern;

/**
 * Rule 5: SQL injection detection.
 * Detects when an attacker attempts to inject SQL code into a web application
 * through input fields or URL parameters, hoping the site will execute it
 * directly in a database query.
 *
 * Common injection patterns include: ' OR '1'='1', OR 1=1, UNION SELECT,
 * ; DROP TABLE, '; DELETE, admin'-- (comment injection), sleep(5) (time-based),
 * and information_schema queries.
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of pattern matches required (default: 3)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class SqlInjectionRule extends PatternRule {

    private static final Pattern[] PATTERNS = {
            regex("'\\s*or\\s+'?\\w+'?\\s*=\\s*'?\\w+"),     // ' OR '1'='1
            regex("\\bor\\s+1\\s*=\\s*1\\b"),                // OR 1=1
            regex("\\bunion\\b.{0,20}\\bselect\\b"),         // UNION SELECT
            regex(";\\s*drop\\s+(table|database)\\b"),       // ; DROP TABLE
            regex("'\\s*;\\s*(insert|update|delete)\\b"),    // '; DELETE
            regex("'\\s*(--|#)"),                            // admin'--  (comments out the rest)
            regex("\\bsleep\\s*\\(\\s*\\d+\\s*\\)"),         // sleep(5)  (time-based attack)
            regex("information_schema"),                     // reading table names
    };

    @Override
    public String getCode() {
        return "SQL_INJECTION";
    }

    @Override
    protected Pattern[] getPatterns() {
        return PATTERNS;
    }
}
