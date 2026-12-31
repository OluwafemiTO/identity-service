
package dev.femi.identity.password;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;

@Component
public class PasswordPolicy {

    private static final int MIN_CODE_POINTS = 12;
    private static final int MAX_CODE_POINTS = 128;

    private final Set<String> commonPasswords;

    public PasswordPolicy() {
        this.commonPasswords = loadCommonPasswords();
    }

    public String validate(String password, String normalizedEmail) {
        if (password == null) {
            throw weakPassword("Password must not be empty.");
        }

        String normalizedPassword = Normalizer.normalize(
                password,
                Normalizer.Form.NFKC
        );

        int codePoints = normalizedPassword.codePointCount(
                0,
                normalizedPassword.length()
        );

        if (codePoints < MIN_CODE_POINTS) {
            throw weakPassword("Password is too short. Minimum is 12 characters.");
        }

        if (codePoints > MAX_CODE_POINTS) {
            throw weakPassword("Password is too long. Maximum is 128 characters.");
        }

        if (normalizedEmail != null
                && normalizedPassword.equalsIgnoreCase(normalizedEmail)) {
            throw weakPassword("Password must not be your email address.");
        }

        if (commonPasswords.contains(
                normalizedPassword.toLowerCase(Locale.ROOT))) {
            throw weakPassword("Password is too common.");
        }

        return normalizedPassword;
    }

    private Set<String> loadCommonPasswords() {
        Set<String> passwords = new HashSet<>();

        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(
                        new ClassPathResource("common-passwords.txt")
                                .getInputStream(),
                        StandardCharsets.UTF_8
                )
        )) {
            String line;

            while ((line = reader.readLine()) != null) {
                String password = line.trim().toLowerCase(Locale.ROOT);

                if (!password.isEmpty() && !password.startsWith("#")) {
                    passwords.add(password);
                }
            }
        } catch (IOException exception) {
            throw new IllegalStateException(
                    "Could not load common-passwords.txt",
                    exception
            );
        }

        if (passwords.isEmpty()) {
            throw new IllegalStateException(
                    "Common-password list must not be empty"
            );
        }

        return Set.copyOf(passwords);
    }

    private ApiException weakPassword(String message) {
        return new ApiException(ErrorCode.WEAK_PASSWORD, message);
    }
}
