import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Types;

/**
 * Small helpers to build JSON text by hand (no external JSON library,
 * because the project must only use plain Java + JDBC).
 */
public class JsonUtil {

    /** Turns a Java string into a safe JSON string, e.g. He said "hi" -> "He said \"hi\"". */
    public static String quote(String value) {

        if (value == null) {
            return "null";
        }

        StringBuilder result = new StringBuilder("\"");

        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> result.append("\\\"");
                case '\\' -> result.append("\\\\");
                case '\n' -> result.append("\\n");
                case '\r' -> result.append("\\r");
                case '\t' -> result.append("\\t");
                case '<' -> result.append("\\u003c");   // stops "</script>" tricks
                default -> {
                    if (c < 32) {
                        result.append(String.format("\\u%04x", (int) c));
                    } else {
                        result.append(c);
                    }
                }
            }
        }

        return result.append("\"").toString();
    }

    /**
     * Converts the CURRENT row of a ResultSet into a JSON object.
     * It reads the column names from ResultSetMetaData, so we do not have
     * to write the same "append each column" code for every query.
     */
    public static String rowToJson(ResultSet rs) throws SQLException {

        ResultSetMetaData meta = rs.getMetaData();
        StringBuilder json = new StringBuilder("{");

        for (int i = 1; i <= meta.getColumnCount(); i++) {

            if (i > 1) {
                json.append(",");
            }

            json.append(quote(meta.getColumnLabel(i))).append(":");

            int type = meta.getColumnType(i);
            String value = rs.getString(i);

            if (value == null) {
                json.append("null");
            } else if (type == Types.BIT || type == Types.BOOLEAN) {
                json.append(rs.getBoolean(i));
            } else if (isNumber(type)) {
                json.append(value);
            } else {
                json.append(quote(value));
            }
        }

        return json.append("}").toString();
    }

    /** Converts ALL remaining rows of a ResultSet into a JSON array. */
    public static String resultSetToJson(ResultSet rs) throws SQLException {

        StringBuilder json = new StringBuilder("[");
        boolean first = true;

        while (rs.next()) {
            if (!first) {
                json.append(",");
            }
            first = false;
            json.append(rowToJson(rs));
        }

        return json.append("]").toString();
    }

    private static boolean isNumber(int sqlType) {
        return sqlType == Types.INTEGER || sqlType == Types.BIGINT
                || sqlType == Types.SMALLINT || sqlType == Types.TINYINT
                || sqlType == Types.DECIMAL || sqlType == Types.NUMERIC
                || sqlType == Types.DOUBLE || sqlType == Types.FLOAT
                || sqlType == Types.REAL;
    }
}
