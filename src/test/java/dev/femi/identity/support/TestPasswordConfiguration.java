package dev.femi.identity.support;

import java.time.Duration;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import dev.femi.identity.password.Argon2PasswordHasher;
import dev.femi.identity.password.HashConcurrencyLimiter;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordProperties;

@TestConfiguration(proxyBeanMethods = false)
public class TestPasswordConfiguration {

    @Bean
    @Primary
    PasswordHasher testPasswordHasher() {
        PasswordProperties properties = new PasswordProperties();
        properties.setMaxConcurrentHashes(4);
        properties.setWaitTimeout(Duration.ofSeconds(2));

        HashConcurrencyLimiter limiter =
                new HashConcurrencyLimiter(properties);

        return new Argon2PasswordHasher(
                1024,
                1,
                1,
                16,
                32,
                limiter);
    }
}