package dev.femi.identity.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Duration;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class LockoutPolicyTests {

    static Stream<Arguments> failureCountsAndDurations() {
        return Stream.of(
                Arguments.of(5, Duration.ofMinutes(1)),
                Arguments.of(6, Duration.ofMinutes(2)),
                Arguments.of(7, Duration.ofMinutes(4)),
                Arguments.of(8, Duration.ofMinutes(8)),
                Arguments.of(9, Duration.ofMinutes(15)),
                Arguments.of(10, Duration.ofMinutes(15)),
                Arguments.of(20, Duration.ofMinutes(15)));
    }

    @ParameterizedTest
    @MethodSource("failureCountsAndDurations")
    void calculatesLockoutDuration(int failureCount, Duration expected) {
        LockoutProperties properties = new LockoutProperties();

        assertEquals(
                expected,
                LockoutPolicy.durationForFailure(failureCount, properties));
    }

    @Test
    void usesConfiguredThresholdAndDurations() {
        LockoutProperties properties = new LockoutProperties();
        properties.setThreshold(3);
        properties.setBaseDuration(Duration.ofSeconds(30));
        properties.setMaxDuration(Duration.ofMinutes(2));

        assertEquals(
                Duration.ofSeconds(30),
                LockoutPolicy.durationForFailure(3, properties));

        assertEquals(
                Duration.ofMinutes(1),
                LockoutPolicy.durationForFailure(4, properties));

        assertEquals(
                Duration.ofMinutes(2),
                LockoutPolicy.durationForFailure(5, properties));

        assertEquals(
                Duration.ofMinutes(2),
                LockoutPolicy.durationForFailure(6, properties));
    }
}