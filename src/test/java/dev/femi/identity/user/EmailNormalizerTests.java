package dev.femi.identity.user;

import dev.femi.identity.common.ApiException;

import org.junit.jupiter.api.Test;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

class EmailNormalizerTests {

    @Test
    void trimsAndLowercasesEmail() {
        assertEquals(
                "ada@example.com",
                EmailNormalizer.normalize("  ADA@EXAMPLE.COM  ")
        );
    }

    @Test
    void normalizesUsingRootLocaleWhenDefaultLocaleIsTurkish() {
        Locale previousLocale = Locale.getDefault();

        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));

            assertEquals(
                    "ada@example.com",
                    EmailNormalizer.normalize("ADA@EXAMPLE.COM")
            );
        } finally {
            Locale.setDefault(previousLocale);
        }
    }

    @Test
    void rejectsNullEmail() {
        assertThrows(
                ApiException.class,
                () -> EmailNormalizer.normalize(null)
        );
    }

    @Test
    void rejectsEmptyEmail() {
        assertInvalid("");
        assertInvalid("   ");
    }

    @Test
    void rejectsEmailLongerThan254Characters() {
        String email = "a".repeat(243) + "@example.com";

        assertEquals(255, email.length());
        assertInvalid(email);
    }

    @Test
    void acceptsEmailWith254Characters() {
        String email = "a".repeat(242) + "@example.com";

        assertEquals(254, email.length());
        assertEquals(email, EmailNormalizer.normalize(email));
    }

    @Test
    void rejectsNonAsciiCharacters() {
        assertInvalid("ádá@example.com");
        assertInvalid("用户@example.com");
    }

    @Test
    void rejectsWhitespaceInsideEmail() {
        assertInvalid("ada smith@example.com");
        assertInvalid("ada@ example.com");
        assertInvalid("ada@example .com");
    }

    @Test
    void rejectsEmailWithoutExactlyOneAtSymbol() {
        assertInvalid("adaexample.com");
        assertInvalid("ada@@example.com");
        assertInvalid("ada@example@com");
    }

    @Test
    void rejectsEmptyPartsAroundAtSymbol() {
        assertInvalid("@example.com");
        assertInvalid("ada@");
    }

    private void assertInvalid(String email) {
        assertThrows(
                ApiException.class,
                () -> EmailNormalizer.normalize(email)
        );
    }
}