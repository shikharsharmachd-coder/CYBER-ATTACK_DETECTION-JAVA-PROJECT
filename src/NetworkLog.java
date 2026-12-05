import java.time.LocalDateTime;

/**
 * One network activity record, e.g. "192.168.1.20 tried to log in and failed".
 * This replaces the old LogEntry class and carries more detail so that
 * more types of attack can be detected (ports, payload, data size ...).
 */
public class NetworkLog {

    private int logId;                 // set after the record is saved in MySQL
    private LocalDateTime eventTime;   // when the event happened
    private String sourceIp;
    private Integer destinationPort;   // may be null (not every event has a port)
    private String protocol;           // TCP, UDP, HTTP, HTTPS, SSH, FTP, ICMP
    private String eventType;          // LOGIN_SUCCESS, LOGIN_FAILED, WEB_REQUEST, CONNECTION, FILE_TRANSFER
    private String requestData;        // URL, form data or command seen in the event
    private long bytesTransferred;
    private String userAgent;          // browser / tool that made the request

    public NetworkLog(LocalDateTime eventTime, String sourceIp,
                      Integer destinationPort, String protocol,
                      String eventType, String requestData,
                      long bytesTransferred, String userAgent) {

        this.eventTime = eventTime;
        this.sourceIp = sourceIp;
        this.destinationPort = destinationPort;
        this.protocol = protocol;
        this.eventType = eventType;
        this.requestData = requestData;
        this.bytesTransferred = bytesTransferred;
        this.userAgent = userAgent;
    }

    public int getLogId() { return logId; }
    public void setLogId(int logId) { this.logId = logId; }

    public LocalDateTime getEventTime() { return eventTime; }
    public String getSourceIp() { return sourceIp; }
    public Integer getDestinationPort() { return destinationPort; }
    public String getProtocol() { return protocol; }
    public String getEventType() { return eventType; }
    public String getRequestData() { return requestData; }
    public long getBytesTransferred() { return bytesTransferred; }
    public String getUserAgent() { return userAgent; }
}
