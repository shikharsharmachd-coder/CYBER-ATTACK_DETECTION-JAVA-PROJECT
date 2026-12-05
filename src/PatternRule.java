import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Base class for rules that look for attack text inside the request
 * (SQL injection, XSS, path traversal, command injection).
 *
 * All four work the same way - only the list of patterns is different -
 * so the shared logic is written once here (INHERITANCE). Each child class
 * only has to provide its own patterns.
 */
public abstract class PatternRule implements Rule {

    /** Each child class returns the regular expressions it looks for. */
    protected abstract Pattern[] getPatterns();

    @Override
    public String check(NetworkLog log, DetectionRule settings, Connection connection) {

        String request = log.getRequestData();

        if (request == null || request.isEmpty()) {
            return null;
        }

        // Attackers often hide text with URL encoding, e.g. %3Cscript%3E = <script>.
        // So we check both the raw text and the decoded text.
        String decoded = decode(request);

        for (Pattern pattern : getPatterns()) {

            Matcher matcher = pattern.matcher(decoded);
            if (!matcher.find()) {
                matcher = pattern.matcher(request);
                if (!matcher.find()) {
                    continue;
                }
            }

            return "Found \"" + shorten(matcher.group()) + "\" in the request";
        }

        return null;
    }

    /** Makes a case-insensitive regex. Child classes use this to build their list. */
    protected static Pattern regex(String expression) {
        return Pattern.compile(expression, Pattern.CASE_INSENSITIVE);
    }

    private static String decode(String text) {
        try {
            // decode twice to catch double encoding like %253C -> %3C -> <
            String once = URLDecoder.decode(text, StandardCharsets.UTF_8);
            return URLDecoder.decode(once, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return text;   // not valid URL encoding - just use the raw text
        }
    }

    private static String shorten(String text) {
        text = text.trim();
        return text.length() > 40 ? text.substring(0, 40) + "..." : text;
    }
}
