
package dev.femi.identity.password;

public interface PasswordHasher {

    String hash(String password);

    boolean verify(String password, String storedHash);

    boolean needsRehash(String storedHash);

    void burnVerify(String password);
}
