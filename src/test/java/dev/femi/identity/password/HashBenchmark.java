
package dev.femi.identity.password;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertNotNull;

@Tag("benchmark")
class HashBenchmark {

    @Test
    void benchmarkArgon2HashAndVerify() {
        PasswordProperties properties = new PasswordProperties();

        HashConcurrencyLimiter limiter = new HashConcurrencyLimiter(properties);

        PasswordHasher hasher = new Argon2PasswordHasher(
                properties.getMemoryKiB(),
                properties.getIterations(),
                properties.getParallelism(),
                properties.getSaltLength(),
                properties.getHashLength(),
                limiter);

        String password = "benchmark-password-2026";

        for (int i = 0; i < 5; i++) {
            String hash = hasher.hash(password);
            assertTrue(hasher.verify(password, hash));
        }

        long hashStart = System.nanoTime();

        for (int i = 0; i < 20; i++) {
            hasher.hash(password);
        }

        long hashDuration = System.nanoTime() - hashStart;

        String storedHash = hasher.hash(password);

        long verifyStart = System.nanoTime();

        for (int i = 0; i < 20; i++) {
            assertTrue(hasher.verify(password, storedHash));
        }

        long verifyDuration = System.nanoTime() - verifyStart;

        double averageHashMs = hashDuration / 20.0 / 1_000_000;
        double averageVerifyMs = verifyDuration / 20.0 / 1_000_000;

        System.out.printf(
                "%nArgon2 benchmark (%d KiB, %d iterations, %d parallelism)%n",
                properties.getMemoryKiB(),
                properties.getIterations(),
                properties.getParallelism());

        System.out.printf("Average hash:   %.2f ms%n", averageHashMs);
        System.out.printf("Average verify: %.2f ms%n", averageVerifyMs);

        assertNotNull(storedHash);
    }
}
