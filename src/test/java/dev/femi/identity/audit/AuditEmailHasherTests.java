package dev.femi.identity.audit;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class AuditEmailHasherTests {

    private static final String KEY = "identity-service-test-audit-key-2027-01-01";

    @Test
    void sameEmailAndKeyProduceSameHash() {
        AuditEmailHasher first = new AuditEmailHasher(KEY);
        AuditEmailHasher second = new AuditEmailHasher(KEY);

        assertThat(first.hash("ada@example.com"))
                .isEqualTo(second.hash("ada@example.com"));
    }

    @Test
    void differentKeysProduceDifferentHashes() {
        AuditEmailHasher first = new AuditEmailHasher(KEY);
        AuditEmailHasher second = new AuditEmailHasher("another-test-audit-key-2027-01-01");

        assertThat(first.hash("ada@example.com"))
                .isNotEqualTo(second.hash("ada@example.com"));
    }

    @Test
    void hashIs64CharacterLowercaseHex() {
        AuditEmailHasher hasher = new AuditEmailHasher(KEY);

        assertThat(hasher.hash("ada@example.com"))
                .hasSize(64)
                .matches("[0-9a-f]{64}");
    }

    @Test
    void rejectsAuditHashKeysShorterThan32Bytes() {
        org.junit.jupiter.api.Assertions.assertThrows(
                IllegalStateException.class,
                () -> new AuditEmailHasher("too-short"));
    }

    @Test
    void emailHashingIsCaseInsensitiveAndTrimsWhitespace() {
        AuditEmailHasher hasher = new AuditEmailHasher(KEY);

        assertThat(hasher.hash("  ADA@EXAMPLE.COM  "))
                .isEqualTo(hasher.hash("ada@example.com"));
    }

    @Test
    void emailHashingTruncatesInputTo254Characters() {
        AuditEmailHasher hasher = new AuditEmailHasher(KEY);

        String longEmail = "a".repeat(300);

        assertThat(hasher.hash(longEmail))
                .isEqualTo(hasher.hash("a".repeat(254)));
    }
}