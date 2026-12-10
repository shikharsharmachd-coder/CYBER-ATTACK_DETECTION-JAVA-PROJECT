# CyberGuard: Cyber Attack Detection System

An educational, web-based cyber attack detection **simulator**. An administrator enters or
uploads network activity records. A rule-based Java engine checks every record against
12 detection rules, raises alerts, gives each IP address a risk score, and keeps the attack
history and reports in MySQL.

> CyberGuard only analyses the records you give it. It does not watch live traffic and does
> not stop real attacks.

**Stack:** HTML, CSS, JavaScript (frontend) · Java with the built-in `com.sun.net.httpserver`
(backend) · JDBC + MySQL (storage). The only library is the MySQL JDBC driver in `lib/`.

---

## 1. Setup

### Requirements
- Java 17 or newer (developed on Java 21)
- MySQL 8

### Create the database
```bash
mysql -u root -p < database/schema.sql
```
This creates the `cyberguard` database: 6 tables, the 12 rules and 2 sample blacklisted IPs.
Running it again **deletes all data**.

### Set environment variables
| Variable | Purpose |
|---|---|
| `DB_USER`, `DB_PASSWORD` | MySQL login (required) |
| `DB_URL` | Optional. Defaults to `jdbc:mysql://localhost:3306/cyberguard` |
| `ADMIN_USERNAME`, `ADMIN_PASSWORD` | Optional. Creates the first admin when the `admins` table is empty |

Or create an admin by hand:
```bash
java -cp "out;lib/*" CreateAdmin        # Windows  (use out:lib/* on Mac/Linux)
```

### Run
```bash
run.bat          # Windows
./run.sh         # Mac / Linux
```
Open **http://localhost:8080**, sign in, then click **Load demo data** on the dashboard.
The demo file `web/samples/demo_attacks.csv` contains 112 records with an example of
all 12 attack types.

### Self-tests (no database needed)
```bash
java -cp "out;lib/*" RuleTests
```

### Run it online with GitHub Codespaces (no install)
1. On the GitHub repo page: **Code → Codespaces → Create codespace on main**.
2. Wait for it to open (first time takes a few minutes; MySQL and the schema are set up automatically).
3. In the terminal run `bash .devcontainer/start.sh` and type an admin username and password the first time.
4. Open the **Ports** tab → port 8080 → open the link. To let others open it, right-click → **Port Visibility → Public**.

---

## 2. How it works

```
 Browser (HTML/CSS/JS)                 Java server (port 8080)                   MySQL
 ---------------------                 -----------------------                   -----
 form / CSV upload  ── POST /api/logs ─▶ LogHandler
                                          └─ LogValidator   (check fields)
                                          └─ LogProcessor
                                               1. LogDAO.insertLog ───────────▶ network_logs
                                               2. DetectionEngine.analyze
                                                    runs all 12 Rule classes
                                                    (time rules count rows) ◀──  network_logs
                                               3. LogDAO.updateDetectionResult ▶ network_logs
                                               4. AlertDAO.createOrUpdateAlert ▶ alerts
 dashboard / reports ◀── JSON ────────── ReportHandler / ReportDAO ◀───────────  (SQL GROUP BY)
```

1. **Collect.** A record comes from the form, a CSV file, or the admin login page itself.
2. **Save first.** The record is inserted *before* analysis, so "how many events from this
   IP in the last N minutes" also counts the current one.
3. **Analyse.** `DetectionEngine` runs **every** enabled rule, not just the first that matches.
4. **Score.** Each match adds the rule's risk points to the record. An IP's risk score is the
   sum over all its records (`RiskLevel`: 1-29 Low, 30-59 Medium, 60-99 High, 100+ Critical).
5. **Alert.** One alert per IP + threat. If the same attack repeats within 10 minutes while the
   alert is open, its `occurrences` counter goes up instead of creating duplicates.

### The 12 rules

| # | Rule (class) | Condition (default) | Severity |
|---|---|---|---|
| 1 | Brute-force login (`BruteForceRule`) | ≥ 5 `LOGIN_FAILED` from one IP in 10 min | High |
| 2 | Blacklisted IP (`BlacklistRule`) | Source IP is in `blacklisted_ips` | Critical |
| 3 | Port scan (`PortScanRule`) | ≥ 10 different ports from one IP in 1 min | High |
| 4 | DoS / flood (`DosFloodRule`) | ≥ 60 events from one IP in 1 min | Critical |
| 5 | SQL injection (`SqlInjectionRule`) | `' OR '1'='1`, `UNION SELECT`, `sleep(5)` ... | Critical |
| 6 | Cross-site scripting (`XssRule`) | `<script`, `onerror=`, `javascript:` ... | High |
| 7 | Path traversal (`PathTraversalRule`) | `../`, `%2e%2e%2f`, `/etc/passwd` ... | High |
| 8 | Command injection (`CommandInjectionRule`) | `; whoami`, `\| nc`, `$(...)` ... | Critical |
| 9 | Off-hours login (`OffHoursLoginRule`) | `LOGIN_SUCCESS` between 00:00 and 05:00 | Medium |
| 10 | Data exfiltration (`DataExfiltrationRule`) | ≥ 50 MB in one event | High |
| 11 | Attack tool (`ScannerToolRule`) | User agent contains sqlmap, nikto, nmap ... | Medium |
| 12 | Invalid / spoofed IP (`InvalidIpRule`) | Malformed IP, or reserved range (0.x, 224+) | Medium |

Thresholds, time windows, severity, risk points and on/off can be changed on the
**Detection rules** page. They are stored in the `detection_rules` table.

---

## 3. Java class map

| Group | Classes |
|---|---|
| Start-up | `Server` (registers handlers), `CreateAdmin` (command-line tool), `TestDatabase`, `RuleTests` |
| HTTP handlers | `ApiHandler` (base class: login check, CSRF check, error handling), `AuthHandler`, `LogHandler`, `AlertHandler`, `IpHandler`, `RuleHandler`, `ReportHandler`, `StaticFileHandler` |
| Detection | `Rule` (interface), `PatternRule` (abstract base for the 4 text rules), 12 rule classes, `DetectionEngine`, `LogProcessor`, `RiskLevel`, `IpValidator` |
| Models | `NetworkLog`, `Detection`, `DetectionRule`, `Admin` |
| Database (JDBC) | `DatabaseConnection`, `LogDAO`, `AlertDAO`, `AdminDAO`, `BlacklistDAO`, `RuleDAO`, `IpDAO`, `ReportDAO` |
| Utilities | `HttpUtil`, `JsonUtil`, `SessionManager`, `PasswordUtil`, `LogValidator`, `CsvParser` |

**OOP concepts used:** an *interface* (`Rule`), *inheritance* and an *abstract class*
(`PatternRule` → 4 rules; `ApiHandler` → 6 handlers), *polymorphism* (`DetectionEngine`
calls `rule.check()` without knowing the concrete class), and *encapsulation* (private
fields with getters in the models).

---

## 4. Security features of the application itself

- **No SQL injection:** every query uses `PreparedStatement` with `?` placeholders.
- **Passwords:** salted PBKDF2-HMAC-SHA256 (65,536 iterations), compared in constant time.
- **Lockout:** 5 wrong passwords lock the account for 15 minutes. Every attempt goes into
  `admin_login_history` *and* through the detection engine.
- **Sessions:** a 256-bit random token in an `HttpOnly; SameSite=Strict` cookie.
  JavaScript cannot read it, and other websites cannot use it.
- **CSRF:** POST requests whose `Origin` header is another site are rejected.
- **XSS:** the frontend only writes data with `textContent`, never `innerHTML`. A stored
  `<script>` attack is shown as text.
- **Path traversal:** `StaticFileHandler` refuses any path that leaves the `web/` folder.
- **Protected pages:** `/app/*` redirects to `/login` without a valid session.
- **Hardening headers:** `X-Frame-Options: DENY`, `nosniff`, `no-store`. The server listens
  only on `localhost`.
- **CSV export:** values starting with `= + - @` are escaped (CSV-injection protection).

## 5. Known limitations (good to mention in a viva)

- Sessions are kept in memory, so restarting the server logs everyone out.
- A new JDBC connection is opened per request (a connection pool would be used in production).
- Rules are signature/threshold based, so new attack patterns need new rules (no machine learning).
- It runs on plain HTTP on localhost. A real deployment would need HTTPS.

## 6. CSV format

```
timestamp,source_ip,destination_port,protocol,event_type,request_data,bytes_transferred,user_agent
2026-12-05 14:30:00,192.168.1.20,443,HTTPS,WEB_REQUEST,GET /home,5120,Mozilla/5.0
```
- Only `source_ip` and `event_type` are required. Up to 2,000 rows / 2 MB per file.
- `event_type`: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `WEB_REQUEST`, `CONNECTION`, `FILE_TRANSFER`
- `protocol`: `TCP`, `UDP`, `HTTP`, `HTTPS`, `SSH`, `FTP`, `ICMP`
- `timestamp`: `yyyy-MM-dd HH:mm[:ss]`, or `HH:mm` for today, or empty for "now".
- Fields containing commas go in double quotes. Bad rows are skipped and reported by row number.
