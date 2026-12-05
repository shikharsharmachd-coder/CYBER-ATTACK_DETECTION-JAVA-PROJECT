import java.util.regex.Pattern;

/**
 * Rule 6: Cross-site scripting (XSS).
 * The attacker sends JavaScript hoping the website shows it to other users,
 * where it would run in their browsers (e.g. to steal their cookies).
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
