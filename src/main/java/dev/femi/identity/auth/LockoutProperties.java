package dev.femi.identity.auth;

import java.time.Duration;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@ConfigurationProperties(prefix = "identity.lockout")
@Validated
public class LockoutProperties {

    @Min(1)
    private int threshold = 5;

    @NotNull
    private Duration baseDuration = Duration.ofMinutes(1);

    @NotNull
    private Duration maxDuration = Duration.ofMinutes(15);

    public int getThreshold() {
        return threshold;
    }

    public void setThreshold(int threshold) {
        this.threshold = threshold;
    }

    public Duration getBaseDuration() {
        return baseDuration;
    }

    public void setBaseDuration(Duration baseDuration) {
        this.baseDuration = baseDuration;
    }

    public Duration getMaxDuration() {
        return maxDuration;
    }

    public void setMaxDuration(Duration maxDuration) {
        this.maxDuration = maxDuration;
    }

    @AssertTrue(message = "Lockout durations must be positive and maximum must be at least the base duration")
    public boolean isDurationConfigurationValid() {
        return baseDuration != null
                && maxDuration != null
                && !baseDuration.isZero()
                && !baseDuration.isNegative()
                && !maxDuration.isZero()
                && !maxDuration.isNegative()
                && maxDuration.compareTo(baseDuration) >= 0;
    }
}