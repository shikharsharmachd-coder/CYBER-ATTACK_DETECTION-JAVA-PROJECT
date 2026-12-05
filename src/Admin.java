import java.time.LocalDateTime;

/**
 * An administrator account, loaded from the admins table.
 */
public class Admin {

    private int adminId;
    private String username;
    private String fullName;
    private String passwordHash;
    private String salt;
    private int failedAttempts;
    private LocalDateTime lockedUntil;   // null when the account is not locked

    public Admin(int adminId, String username, String fullName,
                 String passwordHash, String salt,
                 int failedAttempts, LocalDateTime lockedUntil) {
        this.adminId = adminId;
        this.username = username;
        this.fullName = fullName;
        this.passwordHash = passwordHash;
        this.salt = salt;
        this.failedAttempts = failedAttempts;
        this.lockedUntil = lockedUntil;
    }

    public int getAdminId() { return adminId; }
    public String getUsername() { return username; }
    public String getFullName() { return fullName; }
    public String getPasswordHash() { return passwordHash; }
    public String getSalt() { return salt; }
    public int getFailedAttempts() { return failedAttempts; }
    public LocalDateTime getLockedUntil() { return lockedUntil; }

    /** True while the account is temporarily locked after too many wrong passwords. */
    public boolean isLocked() {
        return lockedUntil != null && lockedUntil.isAfter(LocalDateTime.now());
    }
}
