/**
 * The result of ONE rule matching ONE network record.
 * Example: ruleCode = "SQL_INJECTION", severity = "CRITICAL", riskPoints = 40.
 * A single record can produce several detections (e.g. SQL injection
 * sent by sqlmap from a blacklisted IP = three detections).
 */
public class Detection {

    private String ruleCode;
    private String threatName;
    private String severity;
    private int riskPoints;
    private String message;

    public Detection(String ruleCode, String threatName, String severity,
                     int riskPoints, String message) {
        this.ruleCode = ruleCode;
        this.threatName = threatName;
        this.severity = severity;
        this.riskPoints = riskPoints;
        this.message = message;
    }

    public String getRuleCode() { return ruleCode; }
    public String getThreatName() { return threatName; }
    public String getSeverity() { return severity; }
    public int getRiskPoints() { return riskPoints; }
    public String getMessage() { return message; }

    public String toJson() {
        return "{"
                + "\"rule_code\":" + JsonUtil.quote(ruleCode) + ","
                + "\"threat\":" + JsonUtil.quote(threatName) + ","
                + "\"severity\":" + JsonUtil.quote(severity) + ","
                + "\"risk_points\":" + riskPoints + ","
                + "\"message\":" + JsonUtil.quote(message)
                + "}";
    }
}
