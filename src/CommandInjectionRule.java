import java.util.regex.Pattern;

/**
 * Rule 8: Command injection.
 * The attacker adds operating-system commands to an input, hoping the
 * server runs them, e.g.  ping?host=8.8.8.8; rm -rf /
 */
public class CommandInjectionRule extends PatternRule {

    private static final Pattern[] PATTERNS = {
            regex(";\\s*(rm|cat|wget|curl|nc|bash|sh|whoami|uname|ls)\\b"),   // ; whoami
            regex("\\|\\s*(nc|bash|sh|cat|whoami)\\b"),                       // | nc
            regex("&&\\s*(wget|curl|rm|whoami|cat)\\b"),                      // && wget
            regex("`[^`]+`"),                                                 // `command`
            regex("\\$\\([^)]+\\)"),                                          // $(command)
            regex("/bin/(ba)?sh\\b"),                                         // /bin/bash
            regex("\\b(cmd\\.exe|powershell)\\b"),                            // Windows shells
    };

    @Override
    public String getCode() {
        return "COMMAND_INJECTION";
    }

    @Override
    protected Pattern[] getPatterns() {
        return PATTERNS;
    }
}
