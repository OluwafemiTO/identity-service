package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;

import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import dev.femi.identity.auth.LoginRequest;
import dev.femi.identity.auth.RegisterRequest;
import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;
import dev.femi.identity.password.HashConcurrencyLimiter;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordProperties;
import dev.femi.identity.support.IntegrationTestSupport;

class SaturationTests extends IntegrationTestSupport {

    private static final String EMAIL = "saturation@example.com";
    private static final String PASSWORD = "Mango!River-Quartz-9281";

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @MockitoSpyBean
    private PasswordHasher passwordHasher;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    @Test
    void saturatedLimiterRejectsAdditionalWork() throws Exception {
        PasswordProperties properties = new PasswordProperties();
        properties.setMaxConcurrentHashes(1);
        properties.setWaitTimeout(Duration.ofMillis(100));

        HashConcurrencyLimiter limiter = new HashConcurrencyLimiter(properties);

        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        ExecutorService executor = Executors.newSingleThreadExecutor();

        try {
            Future<?> first = executor.submit(() -> limiter.execute(() -> {
                entered.countDown();

                try {
                    if (!release.await(5, TimeUnit.SECONDS)) {
                        throw new IllegalStateException(
                                "Test release timed out");
                    }
                } catch (InterruptedException exception) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException(exception);
                }

                return null;
            }));

            assertThat(entered.await(2, TimeUnit.SECONDS)).isTrue();

            assertThatThrownBy(() -> limiter.execute(() -> null))
                    .isInstanceOf(ApiException.class)
                    .satisfies(exception -> assertThat(
                            ((ApiException) exception).getErrorCode())
                            .isEqualTo(ErrorCode.SERVICE_BUSY));

            release.countDown();
            first.get(5, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }

    @Test
    void busyPasswordVerificationDoesNotIncrementFailuresOrAudit()
            throws Exception {

        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(EMAIL, PASSWORD))))
                .andExpect(status().isCreated());

        jdbcTemplate.update(
                "UPDATE users SET failed_login_count = 2 WHERE email = ?",
                EMAIL);

        doAnswer(invocation -> {
            throw new ApiException(ErrorCode.SERVICE_BUSY);
        }).when(passwordHasher).verify(anyString(), anyString());

        mockMvc.perform(post("/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, "Wrong-Password-9281"))))
                .andExpect(status().isServiceUnavailable())
                .andExpect(header().string("Retry-After", "1"));

        Integer failureCount = jdbcTemplate.queryForObject(
                "SELECT failed_login_count FROM users WHERE email = ?",
                Integer.class,
                EMAIL);

        Integer failedAuditEvents = jdbcTemplate.queryForObject(
                """
                        SELECT COUNT(*)
                        FROM audit_events
                        WHERE type = 'LOGIN_FAILED'
                        """,
                Integer.class);

        assertThat(failureCount).isEqualTo(2);
        assertThat(failedAuditEvents).isZero();
    }
}