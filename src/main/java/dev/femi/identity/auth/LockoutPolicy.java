package dev.femi.identity.auth;

import java.time.Duration;
import java.util.Objects;

public final class LockoutPolicy {

    private LockoutPolicy() {
    }

    public static Duration durationForFailure(
            int failureCount,
            LockoutProperties properties) {

        Objects.requireNonNull(properties, "properties");

        if (failureCount < properties.getThreshold()) {
            throw new IllegalArgumentException(
                    "Failure count must reach the lockout threshold");
        }

        Duration duration = properties.getBaseDuration();
        Duration maximum = properties.getMaxDuration();

        int additionalFailures = failureCount - properties.getThreshold();

        for (int i = 0; i < additionalFailures; i++) {
            if (duration.compareTo(maximum) >= 0) {
                return maximum;
            }

            try {
                duration = duration.multipliedBy(2);
            } catch (ArithmeticException exception) {
                return maximum;
            }

            if (duration.compareTo(maximum) > 0) {
                return maximum;
            }
        }

        return duration;
    }
}