import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Password hashing with PBKDF2 (built into Java, no extra library needed).
 *
 * Why not store the password directly?  If the database is ever leaked,
 * attackers would see every password. With hashing they only see a
 * one-way hash. The random "salt" makes two equal passwords produce
 * different hashes, and 65,536 iterations make guessing very slow.
 *
 * Configuration:
 *   - Algorithm: PBKDF2WithHmacSHA256
 *   - Iterations: 65,536 (slows down brute-force attacks)
 *   - Key length: 256 bits (32 bytes)
 *   - Salt length: 16 bytes (128 bits, randomly generated)
 *
 * Best practices:
 *   - Never store passwords in plain text
 *   - Use verifyPassword() for constant-time comparison to prevent timing attacks
 *   - Generate a new salt for each password
 */
public class PasswordUtil {

    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 65536;
    private static final int KEY_LENGTH_BITS = 256;
    private static final int SALT_BYTES = 16;

    private static final SecureRandom random = new SecureRandom();

    /** Creates a new random salt, encoded as text. */
    public static String generateSalt() {
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    /** Hashes a password with the given salt. */
    public static String hashPassword(String password, String salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(
                    password.toCharArray(),
                    Base64.getDecoder().decode(salt),
                    ITERATIONS,
                    KEY_LENGTH_BITS
            );

            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITHM);
            byte[] hash = factory.generateSecret(spec).getEncoded();
            spec.clearPassword();

            return Base64.getEncoder().encodeToString(hash);

        } catch (Exception e) {
            throw new RuntimeException("Password hashing failed", e);
        }
    }

    /**
     * Checks a typed password against the stored hash.
     * MessageDigest.isEqual compares in constant time, so an attacker
     * cannot learn anything from how long the comparison takes.
     */
    public static boolean verifyPassword(String password, String salt, String storedHash) {
        String typedHash = hashPassword(password, salt);
        return MessageDigest.isEqual(
                typedHash.getBytes(),
                storedHash.getBytes()
        );
    }
}
