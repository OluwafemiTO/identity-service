
package dev.femi.identity.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.util.List;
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
import org.springframework.test.web.servlet.MvcResult;

import dev.femi.identity.audit.AuditEventRecord;
import dev.femi.identity.db.JormClient;
import dev.femi.identity.password.Argon2PasswordHasher;
import dev.femi.identity.password.HashConcurrencyLimiter;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordProperties;
import dev.femi.identity.support.IntegrationTestSupport;
import dev.femi.identity.user.UserRecord;

class LoginTests extends IntegrationTestSupport {

    private static final String REGISTER_URL = "/v1/auth/register";
    private static final String LOGIN_URL = "/v1/auth/login";
    private static final String EMAIL = "ada@example.com";
    private static final String PASSWORD = "Mango!River-Quartz-9281";

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private JormClient jorm;

    @Autowired
    private LoginAttemptTracker loginAttemptTracker;

    @MockitoSpyBean
    private PasswordHasher passwordHasher;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    private void registerUser() throws Exception {
        String body = objectMapper.writeValueAsString(
                new RegisterRequest(EMAIL, PASSWORD));

        mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isCreated());
    }

    @Test
    void validLoginUpdatesLastLoginAndCreatesAuditEvent() throws Exception {
        registerUser();

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, PASSWORD));

        MvcResult result = mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isOk())
                .andReturn();

        var response = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(response.get("email").stringValue())
                .isEqualTo(EMAIL);

        assertThat(response.get("status").stringValue())
                .isEqualTo("ACTIVE");

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(user.lastLoginAt()).isNotNull();
        assertThat(user.failedLoginCount()).isZero();
        assertThat(user.lockedUntil()).isNull();

        List<AuditEventRecord> events = jorm.auditEvent().findMany();

        assertThat(events)
                .filteredOn(event -> event.type().equals("LOGIN_SUCCEEDED"))
                .hasSize(1);

        AuditEventRecord loginEvent = events.stream()
                .filter(event -> event.type().equals("LOGIN_SUCCEEDED"))
                .findFirst()
                .orElseThrow();

        assertThat(loginEvent.subjectUserId())
                .isEqualTo(user.id());

        assertThat(loginEvent.attemptedEmailHash()).isNull();
    }

    @Test
    void unknownEmailAndWrongPasswordReturnIdenticalCredentialsError()
            throws Exception {
        registerUser();

        MvcResult unknownEmail = mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest("unknown@example.com", PASSWORD))))
                .andReturn();

        MvcResult wrongPassword = mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, "Wrong-Password-9281"))))
                .andReturn();

        assertThat(unknownEmail.getResponse().getStatus()).isEqualTo(401);
        assertThat(wrongPassword.getResponse().getStatus()).isEqualTo(401);

        var unknownBody = objectMapper.readTree(
                unknownEmail.getResponse().getContentAsString());

        var wrongBody = objectMapper.readTree(
                wrongPassword.getResponse().getContentAsString());

        assertThat(unknownBody.at("/error/code").stringValue())
                .isEqualTo(wrongBody.at("/error/code").stringValue());

        assertThat(unknownBody.at("/error/message").stringValue())
                .isEqualTo(wrongBody.at("/error/message").stringValue());

        var body = objectMapper.readTree(
                unknownEmail.getResponse().getContentAsString());

        assertThat(body.at("/error/code").stringValue())
                .isEqualTo("INVALID_CREDENTIALS");

        assertThat(body.at("/error/message").stringValue())
                .isEqualTo("Invalid email or password");
    }

    @Test
    void malformedEmailReturnsGenericCredentialsError() throws Exception {
        MvcResult result = mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest("not-an-email", PASSWORD))))
                .andExpect(status().isUnauthorized())
                .andReturn();

        var body = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(body.at("/error/code").stringValue())
                .isEqualTo("INVALID_CREDENTIALS");
    }

    @Test
    void malformedEmailUsesExactlyOneBurnVerify() throws Exception {
        clearInvocations(passwordHasher);

        String body = objectMapper.writeValueAsString(
                new LoginRequest("not-an-email", PASSWORD));

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isUnauthorized());

        verify(passwordHasher, times(1)).burnVerify(PASSWORD);

        verify(passwordHasher, never()).verify(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void unknownEmailUsesExactlyOneBurnVerify() throws Exception {
        clearInvocations(passwordHasher);

        String body = objectMapper.writeValueAsString(
                new LoginRequest("unknown@example.com", PASSWORD));

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isUnauthorized());

        verify(passwordHasher, times(1)).burnVerify(PASSWORD);
        verify(passwordHasher, never()).verify(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void wrongPasswordUsesExactlyOneVerify() throws Exception {
        registerUser();

        clearInvocations(passwordHasher);

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, "Wrong-Password-9281"));

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isUnauthorized());

        verify(passwordHasher, times(1)).verify(
                eq("Wrong-Password-9281"),
                org.mockito.ArgumentMatchers.anyString());

        verify(passwordHasher, never()).burnVerify(
                org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void lockedAccountUsesExactlyOneBurnVerifyWithoutIncrementingCounter()
            throws Exception {
        registerUser();

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET failed_login_count = 5,
                            locked_until = NOW() + INTERVAL '5 minutes'
                        WHERE email = ?
                        """,
                EMAIL);

        clearInvocations(passwordHasher);

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, PASSWORD));

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isUnauthorized());

        verify(passwordHasher, times(1)).burnVerify(PASSWORD);

        verify(passwordHasher, never()).verify(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.anyString());

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(user.failedLoginCount()).isEqualTo(5);
    }

    @Test
    void inactiveAccountUsesExactlyOneBurnVerifyWithoutIncrementingCounter()
            throws Exception {
        registerUser();

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET status = 'SUSPENDED',
                            failed_login_count = 2
                        WHERE email = ?
                        """,
                EMAIL);

        clearInvocations(passwordHasher);

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, PASSWORD));

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isUnauthorized());

        verify(passwordHasher, times(1)).burnVerify(PASSWORD);

        verify(passwordHasher, never()).verify(
                org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.anyString());

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(user.failedLoginCount()).isEqualTo(2);
    }

    @Test
    void fifthFailedLoginLocksAccount() throws Exception {
        registerUser();

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, "Wrong-Password-9281"));

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post(LOGIN_URL)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body))
                    .andExpect(status().isUnauthorized());
        }

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(user.failedLoginCount()).isEqualTo(5);
        assertThat(user.lockedUntil()).isNotNull();
        assertThat(user.lockedUntil()).isAfter(java.time.Instant.now());
    }

    @Test
    void failureAfterLockExpiryEscalatesLockDuration() throws Exception {
        registerUser();

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET failed_login_count = 5,
                            locked_until = NOW() - INTERVAL '1 minute'
                        WHERE email = ?
                        """,
                EMAIL);

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, "Wrong-Password-9281"));

        java.time.Instant beforeAttempt = java.time.Instant.now();

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isUnauthorized());

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(user.failedLoginCount()).isEqualTo(6);
        assertThat(user.lockedUntil()).isNotNull();

        java.time.Duration remaining = java.time.Duration.between(
                beforeAttempt,
                user.lockedUntil());

        assertThat(remaining.toSeconds())
                .isBetween(110L, 130L);
    }

    @Test
    void successfulLoginResetsFailureCountAndClearsExpiredLock()
            throws Exception {
        registerUser();

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET failed_login_count = 3,
                            locked_until = NOW() - INTERVAL '1 minute'
                        WHERE email = ?
                        """,
                EMAIL);

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, PASSWORD));

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andExpect(status().isOk());

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(user.failedLoginCount()).isZero();
        assertThat(user.lockedUntil()).isNull();
        assertThat(user.lastLoginAt()).isNotNull();
    }

    @Test
    void loginFailureAuditDoesNotExposeAttemptedEmail() throws Exception {
        registerUser();

        String unknownEmail = "unknown@example.com";

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(unknownEmail, PASSWORD))))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, "Wrong-Password-9281"))))
                .andExpect(status().isUnauthorized());

        List<AuditEventRecord> failures = jorm.auditEvent().findMany()
                .stream()
                .filter(event -> event.type().equals("LOGIN_FAILED"))
                .toList();

        assertThat(failures).hasSize(2);

        AuditEventRecord unknownFailure = failures.stream()
                .filter(event -> event.subjectUserId() == null)
                .findFirst()
                .orElseThrow();

        assertThat(unknownFailure.attemptedEmailHash())
                .hasSize(64)
                .matches("[0-9a-f]{64}");

        assertThat(unknownFailure.details())
                .contains("UNKNOWN_EMAIL");

        AuditEventRecord knownFailure = failures.stream()
                .filter(event -> event.subjectUserId() != null)
                .findFirst()
                .orElseThrow();

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(knownFailure.subjectUserId()).isEqualTo(user.id());
        assertThat(knownFailure.attemptedEmailHash()).isNull();
        assertThat(knownFailure.details()).contains("WRONG_PASSWORD");

        assertThat(unknownFailure.attemptedEmailHash())
                .doesNotContain(unknownEmail);
    }

    @Test
    void reachingLockoutThresholdCreatesAccountLockedAuditEvent()
            throws Exception {
        registerUser();

        String body = objectMapper.writeValueAsString(
                new LoginRequest(EMAIL, "Wrong-Password-9281"));

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post(LOGIN_URL)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(body))
                    .andExpect(status().isUnauthorized());
        }

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        List<AuditEventRecord> events = jorm.auditEvent().findMany();

        assertThat(events)
                .filteredOn(event -> event.type().equals("ACCOUNT_LOCKED"))
                .hasSize(1);

        AuditEventRecord lockedEvent = events.stream()
                .filter(event -> event.type().equals("ACCOUNT_LOCKED"))
                .findFirst()
                .orElseThrow();

        assertThat(lockedEvent.subjectUserId()).isEqualTo(user.id());
        assertThat(lockedEvent.attemptedEmailHash()).isNull();
    }

    @Test
    void successfulLoginRehashesPasswordWithCurrentParameters() throws Exception {
        registerUser();

        PasswordProperties properties = new PasswordProperties();
        properties.setMaxConcurrentHashes(4);
        properties.setWaitTimeout(Duration.ofSeconds(2));

        Argon2PasswordHasher weakerHasher = new Argon2PasswordHasher(
                512,
                1,
                1,
                16,
                32,
                new HashConcurrencyLimiter(properties));

        String oldHash = weakerHasher.hash(PASSWORD);

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        jorm.user().update(
                user.id(),
                update -> update.passwordHash(oldHash));

        assertThat(passwordHasher.needsRehash(oldHash)).isTrue();

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().isOk());

        UserRecord updatedUser = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(updatedUser.passwordHash()).isNotEqualTo(oldHash);
        assertThat(passwordHasher.needsRehash(updatedUser.passwordHash()))
                .isFalse();
    }

    @Test
    void thirtyConcurrentFailuresIncrementCounterAtomically() throws Exception {
        registerUser();

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        int attempts = 30;

        ExecutorService executor = Executors.newFixedThreadPool(attempts);
        CountDownLatch ready = new CountDownLatch(attempts);
        CountDownLatch start = new CountDownLatch(1);

        try {
            List<Future<Integer>> results = new java.util.ArrayList<>();

            for (int i = 0; i < attempts; i++) {
                results.add(executor.submit(() -> {
                    ready.countDown();

                    if (!start.await(10, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Start signal timed out");
                    }

                    return jorm.transaction(tx -> loginAttemptTracker.incrementFailureCount(
                            tx, user.id()));
                }));
            }

            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            start.countDown();

            for (Future<Integer> result : results) {
                result.get(30, TimeUnit.SECONDS);
            }
        } finally {
            executor.shutdownNow();
        }

        UserRecord updatedUser = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(updatedUser.failedLoginCount()).isEqualTo(30);
    }

    @Test
    void successfulLoginContinuesWhenRehashCapacityIsUnavailable()
            throws Exception {
        registerUser();

        PasswordProperties properties = new PasswordProperties();
        properties.setMaxConcurrentHashes(4);
        properties.setWaitTimeout(Duration.ofSeconds(2));

        Argon2PasswordHasher weakerHasher = new Argon2PasswordHasher(
                512,
                1,
                1,
                16,
                32,
                new HashConcurrencyLimiter(properties));

        String oldHash = weakerHasher.hash(PASSWORD);

        UserRecord user = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        jorm.user().update(
                user.id(),
                update -> update.passwordHash(oldHash));

        clearInvocations(passwordHasher);

        doThrow(new dev.femi.identity.common.ApiException(
                dev.femi.identity.common.ErrorCode.SERVICE_BUSY))
                .when(passwordHasher)
                .hash(PASSWORD);

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().isOk());

        UserRecord updatedUser = jorm.user()
                .findByEmail(EMAIL)
                .orElseThrow();

        assertThat(updatedUser.passwordHash()).isEqualTo(oldHash);
        assertThat(updatedUser.lastLoginAt()).isNotNull();
        assertThat(updatedUser.failedLoginCount()).isZero();

        verify(passwordHasher, times(1)).verify(
                eq(PASSWORD),
                eq(oldHash));

        verify(passwordHasher, times(1)).hash(PASSWORD);
    }

    @Test
    void lockedAndInactiveAccountsRecordCorrectAuditReasons()
            throws Exception {
        registerUser();

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET status = 'SUSPENDED',
                            failed_login_count = 2
                        WHERE email = ?
                        """,
                EMAIL);

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().isUnauthorized());

        jdbcTemplate.update(
                """
                        UPDATE users
                        SET status = 'ACTIVE',
                            failed_login_count = 5,
                            locked_until = NOW() + INTERVAL '5 minutes'
                        WHERE email = ?
                        """,
                EMAIL);

        mockMvc.perform(post(LOGIN_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().isUnauthorized());

        List<AuditEventRecord> failures = jorm.auditEvent().findMany()
                .stream()
                .filter(event -> event.type().equals("LOGIN_FAILED"))
                .toList();

        assertThat(failures)
                .extracting(AuditEventRecord::details)
                .anyMatch(details -> details.contains("NOT_ACTIVE"))
                .anyMatch(details -> details.contains("LOCKED"));
    }
}
