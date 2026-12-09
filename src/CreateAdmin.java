import java.io.Console;
import java.sql.Connection;
import java.util.Scanner;

/**
 * Command-line tool to create an administrator account.
 * There is deliberately NO sign-up page: on a security system, only
 * someone with access to the server should be able to create admins.
 *
 * Uses PBKDF2 password hashing with a generated salt. Admin credentials
 * are stored in the database via AdminDAO.
 *
 * Usage: java -cp "out;lib/*" CreateAdmin
 *
 * Configuration:
 *   - Password minimum length: 8 characters
 *   - Username pattern: 3-50 letters, digits, '_', '.' or '-'
 */
public class CreateAdmin {

    public static void main(String[] args) {

        Console console = System.console();
        Scanner scanner = new Scanner(System.in);

        System.out.println("=== Create CyberGuard administrator ===");

        System.out.print("Username: ");
        String username = scanner.nextLine().trim();

        System.out.print("Full name: ");
        String fullName = scanner.nextLine().trim();

        String password;
        if (console != null) {
            // readPassword hides what you type
            password = new String(console.readPassword("Password (min 8 characters): "));
        } else {
            System.out.print("Password (min 8 characters, will be visible): ");
            password = scanner.nextLine();
        }

        if (!username.matches("[A-Za-z0-9_.-]{3,50}")) {
            System.out.println("Username must be 3-50 letters, digits, '_', '.' or '-'.");
            return;
        }
        if (fullName.isEmpty()) {
            fullName = username;
        }
        if (password.length() < 8) {
            System.out.println("Password must be at least 8 characters.");
            return;
        }

        try (Connection connection = DatabaseConnection.getConnection()) {

            if (AdminDAO.findByUsername(connection, username) != null) {
                System.out.println("An admin called '" + username + "' already exists.");
                return;
            }

            String salt = PasswordUtil.generateSalt();
            String hash = PasswordUtil.hashPassword(password, salt);
            AdminDAO.createAdmin(connection, username, fullName, hash, salt);

            System.out.println("Administrator '" + username + "' created.");

        } catch (Exception e) {
            System.out.println("Failed: " + e.getMessage());
        }
    }
}
