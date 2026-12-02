import java.util.regex.Pattern;

/**
 * Rule 8: Command injection detection.
 * Detects when an attacker attempts to inject operating-system commands into
 * input data that is processed by the server, hoping the server will execute
 * them on the underlying system.
 *
 * Common command injection patterns include: semicolon-separated commands
 * (; rm -rf /, ; whoami), pipe-separated commands (| nc, | cat, | bash),
 * command substitution (&& wget, && curl, && rm, `command`, $(command)),
 * and direct shell references (/bin/bash, cmd.exe, powershell).
 *
 * Configuration (from detection_rules table):
 *   - threshold: minimum number of pattern matches required (default: 3)
 *
 * Returns a descriptive message on match, or null if the rule does not apply.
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
