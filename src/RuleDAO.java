import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;

/**
 * Database access for rule settings (table: detection_rules).
 */
public class RuleDAO {

    public static List<DetectionRule> getAllRules(Connection connection) throws SQLException {

        String sql = """
            SELECT rule_code, rule_name, description, severity, risk_points,
                   threshold_value, threshold_label, time_window, enabled
            FROM detection_rules
            ORDER BY FIELD(severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), rule_name
            """;

        List<DetectionRule> rules = new ArrayList<>();

        try (PreparedStatement statement = connection.prepareStatement(sql);
             ResultSet rs = statement.executeQuery()) {

            while (rs.next()) {
                rules.add(new DetectionRule(
                        rs.getString("rule_code"),
                        rs.getString("rule_name"),
                        rs.getString("description"),
                        rs.getString("severity"),
                        rs.getInt("risk_points"),
                        (Integer) rs.getObject("threshold_value"),   // may be NULL
                        rs.getString("threshold_label"),
                        (Integer) rs.getObject("time_window"),       // may be NULL
                        rs.getBoolean("enabled")
                ));
            }
        }

        return rules;
    }

    public static DetectionRule findRule(Connection connection, String code) throws SQLException {
        for (DetectionRule rule : getAllRules(connection)) {
            if (rule.getCode().equals(code)) {
                return rule;
            }
        }
        return null;
    }

    /** Saves new settings for one rule (from the Rules page). */
    public static void updateRule(Connection connection, String code, boolean enabled,
                                  String severity, int riskPoints,
                                  Integer threshold, Integer timeWindow) throws SQLException {

        String sql = """
            UPDATE detection_rules
            SET enabled = ?, severity = ?, risk_points = ?,
                threshold_value = ?, time_window = ?
            WHERE rule_code = ?
            """;

        try (PreparedStatement statement = connection.prepareStatement(sql)) {

            statement.setBoolean(1, enabled);
            statement.setString(2, severity);
            statement.setInt(3, riskPoints);

            if (threshold == null) {
                statement.setNull(4, Types.INTEGER);
            } else {
                statement.setInt(4, threshold);
            }

            if (timeWindow == null) {
                statement.setNull(5, Types.INTEGER);
            } else {
                statement.setInt(5, timeWindow);
            }

            statement.setString(6, code);
            statement.executeUpdate();
        }
    }
}
