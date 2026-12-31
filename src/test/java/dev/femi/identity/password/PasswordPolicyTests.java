
package dev.femi.identity.password;

import static org.junit.jupiter.api.Assertions.*;

import java.text.Normalizer;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;

class PasswordPolicyTests {

    private PasswordPolicy policy;

    @BeforeEach
    void setUp() {
        policy = new PasswordPolicy();
    }

    @Test
    void acceptsPasswordAtMinimumLength() {
        assertDoesNotThrow(() -> policy.validate("abcdefghijkl", "user@example.com"));
    }

    @Test
    void rejectsPasswordBelowMinimumLength() {
        assertWeakPassword("abcdefghijk", "user@example.com");
    }

    @Test
    void acceptsPasswordAtMaximumLength() {
        String password = "a".repeat(128);

        assertDoesNotThrow(() -> policy.validate(password, "user@example.com"));
    }

    @Test
    void rejectsPasswordAboveMaximumLength() {
        String password = "a".repeat(129);

        assertWeakPassword(password, "user@example.com");
    }

    @Test
    void accepts128EmojiCodePoints() {
        String password = IntStream.range(0, 128)
                .mapToObj(i -> "😀")
                .collect(Collectors.joining());

        assertEquals(128, password.codePointCount(0, password.length()));

        assertDoesNotThrow(() -> policy.validate(password, "user@example.com"));
    }

    @Test
    void rejects129EmojiCodePoints() {
        String password = IntStream.range(0, 129)
                .mapToObj(i -> "😀")
                .collect(Collectors.joining());

        assertWeakPassword(password, "user@example.com");
    }

    @Test
    void rejectsCommonPasswordsCaseInsensitively() {
        assertWeakPassword("PASSWORD123", "user@example.com");
    }

    @Test
    void rejectsPasswordEqualToNormalizedEmail() {
        assertWeakPassword("user@example.com", "USER@example.com");
    }

    @Test
    void normalizesPasswordUsingNfkc() {
        String password = "１２３４５６７８９０ab";

        String normalized = policy.validate(password, "user@example.com");

        assertEquals(
                Normalizer.normalize(password, Normalizer.Form.NFKC),
                normalized);
    }

    @Test
    void doesNotTrimPassword() {
        String password = "  abcdefghij  ";

        assertEquals(password, policy.validate(password, "user@example.com"));
    }

    private void assertWeakPassword(String password, String email) {
        ApiException exception = assertThrows(
                ApiException.class,
                () -> policy.validate(password, email));

        assertEquals(ErrorCode.WEAK_PASSWORD, exception.getErrorCode());
    }
}
