
package dev.femi.identity.password;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;

import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;

class HashConcurrencyLimiterTests {

    private HashConcurrencyLimiter createLimiter(int permits, Duration timeout) {
        PasswordProperties properties = new PasswordProperties();
        properties.setMaxConcurrentHashes(permits);
        properties.setWaitTimeout(timeout);

        return new HashConcurrencyLimiter(properties);
    }

    @Test
    void rejectsThirdCallerWhenBothPermitsAreOccupied() throws Exception {
        HashConcurrencyLimiter limiter = createLimiter(
                2,
                Duration.ofMillis(200));

        ExecutorService executor = Executors.newFixedThreadPool(2);
        CountDownLatch entered = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);

        List<Future<Void>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < 2; i++) {
                futures.add(executor.submit(() -> {
                    limiter.execute(() -> {
                        entered.countDown();

                        try {
                            release.await();
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                            throw new RuntimeException(exception);
                        }

                        return null;
                    });

                    return null;
                }));
            }

            assertTrue(entered.await(2, java.util.concurrent.TimeUnit.SECONDS));

            ApiException exception = assertThrows(
                    ApiException.class,
                    () -> limiter.execute(() -> "third caller"));

            assertEquals(ErrorCode.SERVICE_BUSY, exception.getErrorCode());

        } finally {
            release.countDown();

            for (Future<Void> future : futures) {
                future.get();
            }

            executor.shutdownNow();
        }
    }

    @Test
    void releasesPermitWhenOperationThrows() {
        HashConcurrencyLimiter limiter = createLimiter(
                1,
                Duration.ofMillis(200));

        assertThrows(
                IllegalStateException.class,
                () -> limiter.execute(() -> {
                    throw new IllegalStateException("Simulated hashing failure");
                }));

        assertEquals(
                "success",
                limiter.execute(() -> "success"));
    }
}
