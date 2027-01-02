package dev.femi.identity.user;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Locale;

import org.junit.jupiter.api.Test;

import dev.femi.identity.common.ApiException;

class EmailNormalizerTests {

    @Test
    void trimsAndLowercasesEmail() {
        assertEquals(
                "ada@example.com",
                EmailNormalizer.normalize("  ADA@EXAMPLE.COM  "));
    }

    @Test
    void normalizesUsingRootLocaleWhenDefaultLocaleIsTurkish() {
        Locale previousLocale = Locale.getDefault();

        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));

            assertEquals(
                    "ada@example.com",
                    EmailNormalizer.normalize("ADA@EXAMPLE.COM"));
        } finally {
            Locale.setDefault(previousLocale);
        }
    }

    @Test
    void rejectsNullEmail() {
        assertThrows(
                ApiException.class,
                () -> EmailNormalizer.normalize(null));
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
    void rejectsCharactersThatLowercaseIntoAscii() {
        // U+212A KELVIN SIGN lowercases to an ASCII "k". Validation has to
        // happen before lowercasing, or this would be accepted.
        assertInvalid("\u212A@example.com");
        assertInvalid("\u212Aelvin@example.com");
        assertInvalid("ada@exam\u212Aple.com");
    }

    @Test
    void rejectsWhitespaceInsideEmail() {
        assertInvalid("ada smith@example.com");
        assertInvalid("ada@ example.com");
        assertInvalid("ada@example .com");
        assertInvalid("ada\n@example.com");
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

    @Test
    void rejectsCharactersOutsideTheAllowlist() {
        assertInvalid("a,b@example.com");
        assertInvalid("<a>@example.com");
        assertInvalid("\"a\"@example.com");
        assertInvalid("a;b@example.com");
        assertInvalid("a'b@example.com");
        assertInvalid("ada@exa_mple.com");
        assertInvalid("ada@exam!ple.com");
        assertInvalid("ada@exam+ple.com");
    }

    @Test
    void requiresADotInTheDomain() {
        assertInvalid("ada@localhost");
        assertInvalid("ada@example");
    }

    @Test
    void rejectsMisplacedPunctuation() {
        assertInvalid(".ada@example.com");
        assertInvalid("ada.@example.com");
        assertInvalid("ada..x@example.com");
        assertInvalid("ada@.example.com");
        assertInvalid("ada@example.com.");
        assertInvalid("ada@-example.com");
        assertInvalid("ada@example.com-");
        assertInvalid("ada@example..com");
    }

    @Test
    void acceptsCommonLegitimateShapes() {
        assertEquals(
                "first.last+tag@sub.example.co.uk",
                EmailNormalizer.normalize("First.Last+Tag@Sub.Example.CO.UK"));
        assertEquals(
                "o_brien-x%y@example.com",
                EmailNormalizer.normalize("o_brien-x%y@example.com"));
    }

    private void assertInvalid(String email) {
        assertThrows(
                ApiException.class,
                () -> EmailNormalizer.normalize(email));
    }
}
