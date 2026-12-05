/**
 * The settings of one detection rule, loaded from the detection_rules table.
 * The admin can change these from the Rules page (enable/disable,
 * threshold, time window, risk points, severity).
 */
public class DetectionRule {

    private String code;
    private String name;
    private String description;
    private String severity;
    private int riskPoints;
    private Integer threshold;       // null when the rule has no threshold
    private String thresholdLabel;
    private Integer timeWindow;      // minutes, null when the rule has no window
    private boolean enabled;

    public DetectionRule(String code, String name, String description,
                         String severity, int riskPoints,
                         Integer threshold, String thresholdLabel,
                         Integer timeWindow, boolean enabled) {
        this.code = code;
        this.name = name;
        this.description = description;
        this.severity = severity;
        this.riskPoints = riskPoints;
        this.threshold = threshold;
        this.thresholdLabel = thresholdLabel;
        this.timeWindow = timeWindow;
        this.enabled = enabled;
    }

    public String getCode() { return code; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public String getSeverity() { return severity; }
    public int getRiskPoints() { return riskPoints; }
    public Integer getThreshold() { return threshold; }
    public String getThresholdLabel() { return thresholdLabel; }
    public Integer getTimeWindow() { return timeWindow; }
    public boolean isEnabled() { return enabled; }

    public String toJson() {
        return "{"
                + "\"rule_code\":" + JsonUtil.quote(code) + ","
                + "\"rule_name\":" + JsonUtil.quote(name) + ","
                + "\"description\":" + JsonUtil.quote(description) + ","
                + "\"severity\":" + JsonUtil.quote(severity) + ","
                + "\"risk_points\":" + riskPoints + ","
                + "\"threshold_value\":" + threshold + ","
                + "\"threshold_label\":" + JsonUtil.quote(thresholdLabel) + ","
                + "\"time_window\":" + timeWindow + ","
                + "\"enabled\":" + enabled
                + "}";
    }
}
