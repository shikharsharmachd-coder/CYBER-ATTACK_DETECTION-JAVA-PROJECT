import java.sql.Connection;
import java.sql.SQLException;

/**
 * Every detection rule implements this interface.
 *
 * The DetectionEngine does not need to know how each rule works. It just
 * calls check() on every rule (this is POLYMORPHISM: same method call, different
 * behaviour depending on the actual class).
 *
 * Each rule implements the check() method to determine if a given network log
 * record matches the rule's pattern. The method returns a short explanation
 * on match, or null if the rule does not apply.
 *
 * To add a new rule: write a new class that implements Rule, add it to the list
 * in DetectionEngine, and add a row in the detection_rules table.
 */
public interface Rule {

    /** Must match rule_code in the detection_rules table, e.g. "PORT_SCAN". */
    String getCode();

    /**
     * Checks one network record.
     *
     * @param log        the record being analysed (already saved in MySQL)
     * @param settings   threshold / time window from the database
     * @param connection used by rules that need to look at earlier records
     * @return a short explanation if the rule matches, or null if it does not
     */
    String check(NetworkLog log, DetectionRule settings, Connection connection)
            throws SQLException;
}
