
package dev.femi.identity.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import dev.femi.identity.password.Argon2PasswordHasher;
import dev.femi.identity.password.HashConcurrencyLimiter;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordProperties;

@Configuration
public class PasswordConfig {

    @Bean
    public PasswordHasher passwordHasher(
            PasswordProperties properties,
            HashConcurrencyLimiter limiter
    ) {
        return new Argon2PasswordHasher(
                properties.getMemoryKiB(),
                properties.getIterations(),
                properties.getParallelism(),
                properties.getSaltLength(),
                properties.getHashLength(),
                limiter
        );
    }
}
