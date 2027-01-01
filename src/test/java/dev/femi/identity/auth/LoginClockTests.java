package dev.femi.identity.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

import dev.femi.identity.support.IntegrationTestSupport;
import dev.femi.identity.user.UserRecord;

@Import(LoginClockTests.FixedClockConfiguration.class)
class LoginClockTests extends IntegrationTestSupport {

    private static final Instant FIXED_TIME =
            Instant.parse("2027-01-01T12:00:00Z");

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private dev.femi.identity.db.JormClient jorm;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    @Test
    void lockoutExpiryUsesInjectedClock() throws Exception {
        String email = "clock-test@example.com";
        String password = "Mango!River-Quartz-9281";

        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(email, password))))
                .andExpect(status().isCreated());

        UserRecord user = jorm.user()
                .findByEmail(email)
                .orElseThrow();

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET failed_login_count = 5,
                            locked_until = ?
                        WHERE email = ?
                        """,
                java.sql.Timestamp.from(FIXED_TIME.minusSeconds(60)),
                email);

        mockMvc.perform(post("/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(email, "Wrong-Password-9281"))))
                .andExpect(status().isUnauthorized());

        UserRecord updatedUser = jorm.user()
                .findByEmail(email)
                .orElseThrow();

        assertThat(updatedUser.failedLoginCount()).isEqualTo(6);
        assertThat(updatedUser.lockedUntil())
                .isEqualTo(FIXED_TIME.plusSeconds(120));
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class FixedClockConfiguration {

        @Bean
        @Primary
        Clock fixedClock() {
            return Clock.fixed(FIXED_TIME, ZoneOffset.UTC);
        }
    }
}