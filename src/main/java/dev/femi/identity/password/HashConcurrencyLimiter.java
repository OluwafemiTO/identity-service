
package dev.femi.identity.password;

import java.time.Duration;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.springframework.stereotype.Component;

import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;

@Component
public class HashConcurrencyLimiter {

    private final Semaphore semaphore;
    private final Duration waitTimeout;

    public HashConcurrencyLimiter(PasswordProperties properties) {
        this.semaphore = new Semaphore(
                properties.getMaxConcurrentHashes(),
                true
        );
        this.waitTimeout = properties.getWaitTimeout();
    }

    public <T> T execute(HashOperation<T> operation) {
        boolean acquired = false;

        try {
            acquired = semaphore.tryAcquire(
                    waitTimeout.toMillis(),
                    TimeUnit.MILLISECONDS
            );

            if (!acquired) {
                throw new ApiException(ErrorCode.SERVICE_BUSY);
            }

            return operation.execute();

        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new ApiException(ErrorCode.SERVICE_BUSY);

        } finally {
            if (acquired) {
                semaphore.release();
            }
        }
    }

    @FunctionalInterface
    public interface HashOperation<T> {
        T execute();
    }
}
