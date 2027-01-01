package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import dev.femi.identity.auth.LoginRequest;
import dev.femi.identity.auth.RegisterRequest;
import dev.femi.identity.password.Argon2PasswordHasher;
import dev.femi.identity.password.HashConcurrencyLimiter;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordProperties;
import dev.femi.identity.support.IntegrationTestSupport;

@Tag("benchmark")
class TimingBenchmark extends IntegrationTestSupport {

    private static final int WARMUP = 30;
    private static final int SAMPLES = 300;

    private static final String PASSWORD =
            "Mango!River-Quartz-9281";

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @MockitoSpyBean
    private PasswordHasher passwordHasher;

    @Test
    void benchmarkAuthenticationAndRegistrationTiming() throws Exception {
        PasswordProperties properties = new PasswordProperties();

        PasswordHasher productionHasher = new Argon2PasswordHasher(
                properties.getMemoryKiB(),
                properties.getIterations(),
                properties.getParallelism(),
                properties.getSaltLength(),
                properties.getHashLength(),
                new HashConcurrencyLimiter(properties));

        doAnswer(invocation -> productionHasher.hash(
                invocation.getArgument(0)))
                .when(passwordHasher).hash(org.mockito.ArgumentMatchers.anyString());

        doAnswer(invocation -> productionHasher.verify(
                invocation.getArgument(0),
                invocation.getArgument(1)))
                .when(passwordHasher).verify(
                        org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.anyString());

        doAnswer(invocation -> {
            productionHasher.burnVerify(invocation.getArgument(0));
            return null;
        }).when(passwordHasher).burnVerify(
                org.mockito.ArgumentMatchers.anyString());

        doAnswer(invocation -> productionHasher.needsRehash(
                invocation.getArgument(0)))
                .when(passwordHasher).needsRehash(
                        org.mockito.ArgumentMatchers.anyString());

        String knownEmail = "timing-known@example.com";

        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(knownEmail, PASSWORD))))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isCreated());

        String lockedEmail = "timing-locked@example.com";

        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(lockedEmail, PASSWORD))))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status().isCreated());

        jdbcTemplate.update(
                """
                UPDATE users
                SET failed_login_count = 5,
                    locked_until = NOW() + INTERVAL '10 minutes'
                WHERE email = ?
                """,
                lockedEmail);

        List<Long> unknown = measure(() -> login(
                "missing-" + UUID.randomUUID() + "@example.com",
                PASSWORD,
                401));

        List<Long> wrongPassword = measure(() -> login(
                knownEmail,
                "Wrong-Password-9281",
                401));

        List<Long> locked = measure(() -> login(
                lockedEmail,
                PASSWORD,
                401));

        List<Long> duplicate = measure(() -> register(
                knownEmail,
                PASSWORD,
                409));

        List<Long> newRegistration = measure(() -> register(
                "new-" + UUID.randomUUID() + "@example.com",
                PASSWORD,
                201));

        report("Unknown email", unknown);
        report("Known wrong password", wrongPassword);
        report("Locked account", locked);
        report("Duplicate registration", duplicate);
        report("New registration", newRegistration);

        double baseline = median(unknown);

        System.out.printf("%nLogin median differences against unknown email:%n");
        reportDifference("Wrong password", median(wrongPassword), baseline);
        reportDifference("Locked account", median(locked), baseline);

        assertThat(unknown).hasSize(SAMPLES);
        assertThat(wrongPassword).hasSize(SAMPLES);
        assertThat(locked).hasSize(SAMPLES);
    }

    private List<Long> measure(CheckedOperation operation)
            throws Exception {

        for (int i = 0; i < WARMUP; i++) {
            operation.run();
        }

        List<Long> timings = new ArrayList<>(SAMPLES);

        for (int i = 0; i < SAMPLES; i++) {
            long start = System.nanoTime();
            operation.run();
            timings.add(System.nanoTime() - start);
        }

        return timings;
    }

    private void login(String email, String password, int expectedStatus)
            throws Exception {

        mockMvc.perform(post("/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(email, password))))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status()
                        .is(expectedStatus));
    }

    private void register(String email, String password, int expectedStatus)
            throws Exception {

        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(email, password))))
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.status()
                        .is(expectedStatus));
    }

    private double median(List<Long> values) {
        List<Long> sorted = new ArrayList<>(values);
        Collections.sort(sorted);

        int middle = sorted.size() / 2;

        if (sorted.size() % 2 == 0) {
            return (sorted.get(middle - 1) + sorted.get(middle)) / 2_000_000.0;
        }

        return sorted.get(middle) / 1_000_000.0;
    }

    private double percentile95(List<Long> values) {
        List<Long> sorted = new ArrayList<>(values);
        Collections.sort(sorted);

        int index = (int) Math.ceil(sorted.size() * 0.95) - 1;
        return sorted.get(index) / 1_000_000.0;
    }

    private void report(String name, List<Long> values) {
        System.out.printf(
                "%-24s median: %8.2f ms | p95: %8.2f ms%n",
                name,
                median(values),
                percentile95(values));
    }

    private void reportDifference(
            String name,
            double value,
            double baseline) {

        System.out.printf(
                "%-24s %8.2f%%%n",
                name,
                Math.abs(value - baseline) / baseline * 100);
    }

    @FunctionalInterface
    private interface CheckedOperation {
        void run() throws Exception;
    }
}