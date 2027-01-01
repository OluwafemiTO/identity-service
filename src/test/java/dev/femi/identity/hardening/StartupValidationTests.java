package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;

import dev.femi.identity.audit.AuditEmailHasher;
import dev.femi.identity.password.PasswordProperties;

class StartupValidationTests {

    private static final String SECRET = "this-is-a-test-secret-value-that-must-not-appear";

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(ValidationConfiguration.class);

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(PasswordProperties.class)
    @Import(AuditEmailHasher.class)
    static class ValidationConfiguration {
    }

    @Test
    void missingAuditHashKeyFailsStartup() {
        contextRunner.run(context -> {
            assertThat(context).hasFailed();

            String messages = exceptionMessages(context.getStartupFailure());

            assertThat(messages).contains("AUDIT_HASH_KEY");
            assertThat(messages).doesNotContain(SECRET);
        });
    }

    @Test
    void shortAuditHashKeyFailsStartupWithoutExposingValue() {
        contextRunner
                .withPropertyValues("AUDIT_HASH_KEY=" + SECRET.substring(0, 10))
                .run(context -> {
                    assertThat(context).hasFailed();

                    String messages = exceptionMessages(
                            context.getStartupFailure());

                    assertThat(messages)
                            .contains("AUDIT_HASH_KEY")
                            .doesNotContain(SECRET.substring(0, 10));
                });
    }

    @Test
    void weakArgon2ConfigurationFailsStartup() {
        contextRunner
                .withPropertyValues(
                        "AUDIT_HASH_KEY=" + SECRET,
                        "identity.password.memory-ki-b=1024")
                .run(context -> {
                    assertThat(context).hasFailed();

                    String messages = exceptionMessages(
                            context.getStartupFailure());

                    assertThat(messages)
                            .contains("Argon2 memory")
                            .doesNotContain(SECRET);
                });
    }

    private String exceptionMessages(Throwable exception) {
        StringBuilder messages = new StringBuilder();

        while (exception != null) {
            messages.append(exception.getMessage()).append('\n');
            exception = exception.getCause();
        }

        return messages.toString();
    }

    @Test
    void missingDatabaseUrlFailsStartup() {
        new ApplicationContextRunner()
                .withUserConfiguration(DatabaseUrlConfiguration.class)
                .run(context -> {
                    assertThat(context).hasFailed();

                    String messages = exceptionMessages(
                            context.getStartupFailure());

                    assertThat(messages)
                            .contains("DATABASE_URL");
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class DatabaseUrlConfiguration {

        @Bean
        String requiredDatabaseUrl(Environment environment) {
            return environment.getRequiredProperty("DATABASE_URL");
        }
    }
}