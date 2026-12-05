import java.util.ArrayList;
import java.util.List;

/**
 * Reads CSV text (comma separated values) into rows of fields.
 *
 * We cannot simply use line.split(","), because a field may contain a
 * comma or quotes inside double quotes, for example:
 *   10.0.0.5,WEB_REQUEST,"/search?q=a,b ""quoted"""
 * So we read the text one character at a time and remember whether we
 * are currently inside quotes.
 */
public class CsvParser {

    public static List<String[]> parse(String text) {

        List<String[]> rows = new ArrayList<>();
        List<String> currentRow = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean insideQuotes = false;

        // Remove the invisible "byte order mark" that Excel adds at the start
        if (text.startsWith("﻿")) {
            text = text.substring(1);
        }

        for (int i = 0; i < text.length(); i++) {

            char c = text.charAt(i);

            if (insideQuotes) {

                if (c == '"') {
                    boolean nextIsQuote = i + 1 < text.length() && text.charAt(i + 1) == '"';
                    if (nextIsQuote) {
                        field.append('"');   // "" inside quotes means one real quote
                        i++;
                    } else {
                        insideQuotes = false;
                    }
                } else {
                    field.append(c);
                }

            } else if (c == '"') {
                insideQuotes = true;

            } else if (c == ',') {
                currentRow.add(field.toString());
                field.setLength(0);

            } else if (c == '\n' || c == '\r') {
                // end of a row ("\r\n" on Windows counts as one line break)
                if (c == '\r' && i + 1 < text.length() && text.charAt(i + 1) == '\n') {
                    i++;
                }
                currentRow.add(field.toString());
                field.setLength(0);
                addRowIfNotEmpty(rows, currentRow);
                currentRow = new ArrayList<>();

            } else {
                field.append(c);
            }
        }

        // the last row may not end with a line break
        currentRow.add(field.toString());
        addRowIfNotEmpty(rows, currentRow);

        return rows;
    }

    private static void addRowIfNotEmpty(List<String[]> rows, List<String> row) {
        for (String value : row) {
            if (!value.isBlank()) {
                rows.add(row.toArray(new String[0]));
                return;
            }
        }
    }
}
