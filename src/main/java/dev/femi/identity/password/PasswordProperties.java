
package dev.femi.identity.password;

import java.time.Duration;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@ConfigurationProperties(prefix = "identity.password")
@Validated
public class PasswordProperties {

    @Min(value = 19456, message = "Argon2 memory must be at least 19456 KiB")
    private int memoryKiB = 19456;

    @Min(value = 2, message = "Argon2 iterations must be at least 2")
    private int iterations = 2;

    @Min(value = 1, message = "Argon2 parallelism must be at least 1")
    private int parallelism = 1;

    @Min(value = 16, message = "Argon2 salt length must be at least 16 bytes")
    private int saltLength = 16;

    @Min(value = 32, message = "Argon2 hash length must be at least 32 bytes")
    private int hashLength = 32;

    @Min(value = 1, message = "Maximum concurrent hashes must be at least 1")
    private int maxConcurrentHashes = 4;

    @NotNull(message = "Hash wait timeout must be configured")
    private Duration waitTimeout = Duration.ofSeconds(2);

    public int getMemoryKiB() {
        return memoryKiB;
    }

    public void setMemoryKiB(int memoryKiB) {
        this.memoryKiB = memoryKiB;
    }

    public int getIterations() {
        return iterations;
    }

    public void setIterations(int iterations) {
        this.iterations = iterations;
    }

    public int getParallelism() {
        return parallelism;
    }

    public void setParallelism(int parallelism) {
        this.parallelism = parallelism;
    }

    public int getSaltLength() {
        return saltLength;
    }

    public void setSaltLength(int saltLength) {
        this.saltLength = saltLength;
    }

    public int getHashLength() {
        return hashLength;
    }

    public void setHashLength(int hashLength) {
        this.hashLength = hashLength;
    }

    public int getMaxConcurrentHashes() {
        return maxConcurrentHashes;
    }

    public void setMaxConcurrentHashes(int maxConcurrentHashes) {
        this.maxConcurrentHashes = maxConcurrentHashes;
    }

    public Duration getWaitTimeout() {
        return waitTimeout;
    }

    public void setWaitTimeout(Duration waitTimeout) {
        this.waitTimeout = waitTimeout;
    }

    @AssertTrue(message = "Hash wait timeout must be positive")
    public boolean isWaitTimeoutPositive() {
        return waitTimeout != null
                && !waitTimeout.isZero()
                && !waitTimeout.isNegative();
    }
}
