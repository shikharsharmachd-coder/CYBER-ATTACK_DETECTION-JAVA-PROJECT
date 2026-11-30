import java.util.regex.Pattern;

/**
 * Rule 6: Cross-site scripting (XSS) detection.
 * Detects when an attacker sends JavaScript code through input fields or URLs,
 * hoping the website will reflect it to other users' browsers, where it can
 * execute and steal cookies, session tokens, or other sensitive information.
 *
 * Common XSS patterns include: <script> tags, javascript: URIs, event handler
 * attributes (onerror, onload, onclick, onmouseover, onfocus), hidden iframes
 * or objects, and JavaScript accesses to document.cookie or document.location.
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of pattern matches required (default: 3)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
 */
public class XssRule extends PatternRule {

    private static final Pattern[] PATTERNS = {
            regex("<\\s*script"),                                        // <script>
            regex("javascript\\s*:"),                                    // javascript:alert(1)
            regex("\\bon(error|load|click|mouseover|focus)\\s*="),       // <img onerror=...>
            regex("<\\s*(iframe|object|embed)\\b"),                      // hidden frames
            regex("document\\.(cookie|location)"),                       // cookie stealing
    };

    @Override
    public String getCode() {
        return "XSS";
    }

    @Override
    protected Pattern[] getPatterns() {
        return PATTERNS;
    }
}
