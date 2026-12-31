
package dev.femi.identity.password;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.text.Normalizer;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PasswordHasherTests {

    private static final int MEMORY = 1024;
    private static final int ITERATIONS = 1;
    private static final int PARALLELISM = 1;
    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;

    private PasswordHasher hasher;

    private Argon2PasswordHasher createHasher(
            int memory,
            int iterations,
            int parallelism) {
        PasswordProperties properties = new PasswordProperties();
        properties.setMaxConcurrentHashes(2);
        properties.setWaitTimeout(Duration.ofSeconds(2));

        HashConcurrencyLimiter limiter = new HashConcurrencyLimiter(properties);

        return new Argon2PasswordHasher(
                memory,
                iterations,
                parallelism,
                SALT_LENGTH,
                HASH_LENGTH,
                limiter);
    }

    @BeforeEach
    void setUp() {
        hasher = createHasher(MEMORY, ITERATIONS, PARALLELISM);
    }

    @Test
    void hashesAndVerifiesPassword() {
        String password = "correct-horse-battery";

        String hash = hasher.hash(password);

        assertTrue(hasher.verify(password, hash));
        assertFalse(hasher.verify("wrong-password", hash));
    }

    @Test
    void generatesDifferentHashesForSamePassword() {
        String password = "correct-horse-battery";

        String firstHash = hasher.hash(password);
        String secondHash = hasher.hash(password);

        assertNotEquals(firstHash, secondHash);
    }

    @Test
    void producesStandardArgon2idFormat() {
        String hash = hasher.hash("correct-horse-battery");

        assertTrue(hash.startsWith("$argon2id$v=19$"));
    }

    @Test
    void doesNotRequireRehashForCurrentParameters() {
        String hash = hasher.hash("correct-horse-battery");

        assertFalse(hasher.needsRehash(hash));
    }

    @Test
    void requiresRehashForWeakerParameters() {
        PasswordHasher weakerHasher = createHasher(512, 1, 1);

        String weakHash = weakerHasher.hash("correct-horse-battery");

        assertTrue(hasher.needsRehash(weakHash));
    }

    @Test
    void verifiesComposedAndDecomposedUnicodeEqually() {
        String composed = "café-password-123";
        String decomposed = Normalizer.normalize(
                composed,
                Normalizer.Form.NFD);

        String hash = hasher.hash(composed);

        assertTrue(hasher.verify(decomposed, hash));
    }

    @Test
    void preservesLeadingAndTrailingSpaces() {
        String password = "  correct-horse-battery  ";

        String hash = hasher.hash(password);

        assertTrue(hasher.verify(password, hash));
        assertFalse(hasher.verify(password.trim(), hash));
    }

    @Test
    void burnVerifyDoesNotThrowAndHasComparableTiming() {
        String password = "correct-horse-battery";
        String hash = hasher.hash(password);

        // Warm up both paths.
        assertTrue(hasher.verify(password, hash));
        assertDoesNotThrow(() -> hasher.burnVerify(password));

        long verifyStart = System.nanoTime();
        assertTrue(hasher.verify(password, hash));
        long verifyDuration = System.nanoTime() - verifyStart;

        long burnStart = System.nanoTime();
        assertDoesNotThrow(() -> hasher.burnVerify(password));
        long burnDuration = System.nanoTime() - burnStart;

        long slower = Math.max(verifyDuration, burnDuration);
        long faster = Math.max(1, Math.min(verifyDuration, burnDuration));

        assertTrue(
                slower / (double) faster < 10,
                "burnVerify and verify should have comparable timing");
    }
}
