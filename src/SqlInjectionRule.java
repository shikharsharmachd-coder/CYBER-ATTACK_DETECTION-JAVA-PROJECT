import java.util.regex.Pattern;

/**
 * Rule 5: SQL injection.
 * The attacker types SQL code into a form/URL hoping the website pastes it
 * straight into a query, e.g.  username = admin' OR '1'='1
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
