-- =====================================================================
--  CyberGuard - Cyber Attack Detection System
--  Database schema (MySQL 8)
--
--  Run once:   mysql -u root -p < database/schema.sql
--  Running it again DELETES all data and starts fresh.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS cyberguard;
USE cyberguard;

DROP TABLE IF EXISTS alerts;
DROP TABLE IF EXISTS network_logs;
DROP TABLE IF EXISTS blacklisted_ips;
DROP TABLE IF EXISTS detection_rules;
DROP TABLE IF EXISTS admin_login_history;
DROP TABLE IF EXISTS admins;

-- ---------------------------------------------------------------------
-- 1. Administrators
--    Passwords are never stored. We store a PBKDF2 hash + a random salt.
-- ---------------------------------------------------------------------
CREATE TABLE admins (
    admin_id         INT AUTO_INCREMENT PRIMARY KEY,
    username         VARCHAR(50)  NOT NULL UNIQUE,
    full_name        VARCHAR(100) NOT NULL,
    password_hash    VARCHAR(100) NOT NULL,
    salt             VARCHAR(50)  NOT NULL,
    failed_attempts  INT          NOT NULL DEFAULT 0,
    locked_until     DATETIME     NULL,          -- account lock after too many wrong passwords
    last_login       DATETIME     NULL,
    created_at       TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
);

-- Every login attempt on the admin portal (success or failure)
CREATE TABLE admin_login_history (
    history_id    INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50) NOT NULL,
    ip_address    VARCHAR(45) NOT NULL,
    success       BOOLEAN     NOT NULL,
    message       VARCHAR(100),
    attempted_at  TIMESTAMP   DEFAULT CURRENT_TIMESTAMP
);

-- ---------------------------------------------------------------------
-- 2. Network activity records (entered by hand or uploaded as CSV)
-- ---------------------------------------------------------------------
CREATE TABLE network_logs (
    log_id             INT AUTO_INCREMENT PRIMARY KEY,
    event_time         DATETIME     NOT NULL,     -- when the event happened (from the record)
    source_ip          VARCHAR(45)  NOT NULL,
    destination_port   INT          NULL,
    protocol           VARCHAR(10)  NOT NULL,
    event_type         VARCHAR(30)  NOT NULL,     -- LOGIN_SUCCESS, LOGIN_FAILED, WEB_REQUEST ...
    request_data       VARCHAR(1000),             -- URL / payload / command seen in the event
    bytes_transferred  BIGINT       NOT NULL DEFAULT 0,
    user_agent         VARCHAR(255),

    -- Filled in by the detection engine
    severity           VARCHAR(10)  NOT NULL DEFAULT 'INFO',
    risk_points        INT          NOT NULL DEFAULT 0,
    is_suspicious      BOOLEAN      NOT NULL DEFAULT FALSE,
    detection_result   VARCHAR(500),

    created_at         TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,

    -- Speeds up "how many events from this IP in the last N minutes?"
    INDEX idx_ip_time (source_ip, event_time),
    INDEX idx_time (event_time)
);

-- ---------------------------------------------------------------------
-- 3. Security alerts
--    One alert per (IP, threat) while it is open. Repeats of the same
--    attack increase "occurrences" instead of creating a new alert.
-- ---------------------------------------------------------------------
CREATE TABLE alerts (
    alert_id     INT AUTO_INCREMENT PRIMARY KEY,
    log_id       INT          NOT NULL,
    ip_address   VARCHAR(45)  NOT NULL,
    rule_code    VARCHAR(30)  NOT NULL,
    threat_type  VARCHAR(60)  NOT NULL,
    severity     VARCHAR(10)  NOT NULL,
    description  VARCHAR(500),
    occurrences  INT          NOT NULL DEFAULT 1,
    first_seen   DATETIME     NOT NULL,
    last_seen    DATETIME     NOT NULL,
    status       VARCHAR(10)  NOT NULL DEFAULT 'OPEN',   -- OPEN or RESOLVED
    resolved_by  VARCHAR(50)  NULL,
    resolved_at  DATETIME     NULL,
    created_at   TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (log_id) REFERENCES network_logs(log_id) ON DELETE CASCADE,
    INDEX idx_alert_lookup (ip_address, rule_code, status)
);

-- ---------------------------------------------------------------------
-- 4. Blacklisted (blocked) IP addresses
-- ---------------------------------------------------------------------
CREATE TABLE blacklisted_ips (
    ip_address  VARCHAR(45)  PRIMARY KEY,
    reason      VARCHAR(255),
    added_by    VARCHAR(50),
    added_at    TIMESTAMP    DEFAULT CURRENT_TIMESTAMP
);

-- ---------------------------------------------------------------------
-- 5. Detection rules - the admin can switch rules on/off and change
--    thresholds from the Rules page without touching Java code.
-- ---------------------------------------------------------------------
CREATE TABLE detection_rules (
    rule_code        VARCHAR(30)  PRIMARY KEY,
    rule_name        VARCHAR(60)  NOT NULL,
    description      VARCHAR(300) NOT NULL,
    severity         VARCHAR(10)  NOT NULL,       -- LOW, MEDIUM, HIGH, CRITICAL
    risk_points      INT          NOT NULL,       -- added to the IP's risk score
    threshold_value  INT          NULL,           -- NULL = rule has no threshold
    threshold_label  VARCHAR(60)  NULL,
    time_window      INT          NULL,           -- minutes, NULL = no time window
    enabled          BOOLEAN      NOT NULL DEFAULT TRUE
);

INSERT INTO detection_rules
(rule_code, rule_name, description, severity, risk_points, threshold_value, threshold_label, time_window) VALUES
('BRUTE_FORCE',       'Brute-force login',       'Too many failed logins from one IP in a short time.',                    'HIGH',     25, 5,    'Failed logins',          10),
('BLACKLISTED_IP',    'Blacklisted IP',          'Any activity from an IP address on the blacklist.',                       'CRITICAL', 50, NULL, NULL,                     NULL),
('PORT_SCAN',         'Port scan',               'One IP connects to many different ports in a short time.',               'HIGH',     30, 10,   'Different ports',        1),
('DOS_FLOOD',         'DoS / request flood',     'One IP sends a very large number of events in a short time.',            'CRITICAL', 40, 60,   'Events',                 1),
('SQL_INJECTION',     'SQL injection',           'Request contains SQL attack text such as '' OR 1=1 or UNION SELECT.',    'CRITICAL', 40, NULL, NULL,                     NULL),
('XSS',               'Cross-site scripting',    'Request contains script injection such as <script> or onerror=.',        'HIGH',     30, NULL, NULL,                     NULL),
('PATH_TRAVERSAL',    'Path traversal',          'Request tries to leave the web folder, e.g. ../../etc/passwd.',          'HIGH',     30, NULL, NULL,                     NULL),
('COMMAND_INJECTION', 'Command injection',       'Request tries to run system commands, e.g. ; rm -rf or | nc.',           'CRITICAL', 40, NULL, NULL,                     NULL),
('OFF_HOURS_LOGIN',   'Off-hours login',         'Successful login between midnight and the given hour.',                  'MEDIUM',   15, 5,    'Before hour (0-23)',     NULL),
('DATA_EXFILTRATION', 'Data exfiltration',       'A single event transfers an unusually large amount of data.',            'HIGH',     35, 50,   'Megabytes in one event', NULL),
('SCANNER_TOOL',      'Attack tool detected',    'User agent belongs to a known hacking tool (sqlmap, nikto, nmap ...).',  'MEDIUM',   20, NULL, NULL,                     NULL),
('INVALID_IP',        'Invalid / spoofed IP',    'Source IP is malformed or comes from a reserved range.',                 'MEDIUM',   15, NULL, NULL,                     NULL);

-- A couple of known-bad IPs to start with (documentation ranges, safe to use)
INSERT INTO blacklisted_ips (ip_address, reason, added_by) VALUES
('203.0.113.66',  'Known botnet command server (sample data)', 'system'),
('198.51.100.23', 'Reported for spam and scanning (sample data)', 'system');
