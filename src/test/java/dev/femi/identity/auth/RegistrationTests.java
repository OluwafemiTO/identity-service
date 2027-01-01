
package dev.femi.identity.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import dev.femi.identity.audit.AuditEmailHasher;
import dev.femi.identity.audit.AuditEventRecord;
import dev.femi.identity.audit.AuditService;
import dev.femi.identity.db.JormClient;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordPolicy;
import dev.femi.identity.support.IntegrationTestSupport;
import dev.femi.identity.user.UserRecord;
import tools.jackson.databind.json.JsonMapper;

class RegistrationTests extends IntegrationTestSupport {

    private static final String REGISTER_URL = "/v1/auth/register";
    private static final String PASSWORD = "Mango!River-Quartz-9281";

    @Autowired
    private JormClient jorm;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PasswordHasher passwordHasher;

    @Autowired
    private PasswordPolicy passwordPolicy;

    @Autowired
    private AuditEmailHasher auditEmailHasher;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    private String registrationJson(String email, String password)
            throws Exception {
        return objectMapper.writeValueAsString(
                new RegisterRequest(email, password));
    }

    private MvcResult register(String email, String password)
            throws Exception {
        return mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(registrationJson(email, password)))
                .andReturn();
    }

    @Test
    void validRegistrationCreatesUserAndAuditEvent() throws Exception {
        String requestId = "registration-test-001";

        MvcResult result = mockMvc.perform(post(REGISTER_URL)
                .header("x-request-id", requestId)
                .contentType(MediaType.APPLICATION_JSON)
                .content(registrationJson(
                        "ada@example.com",
                        PASSWORD)))
                .andExpect(status().isCreated())
                .andReturn();

        var response = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(response.properties())
                .extracting(java.util.Map.Entry::getKey)
                .containsExactlyInAnyOrder("id", "email", "createdAt");

        assertThat(response.get("email").stringValue())
                .isEqualTo("ada@example.com");

        assertThat(result.getResponse().getHeader("x-request-id"))
                .isEqualTo(requestId);

        UserRecord user = jorm.user()
                .findByEmail("ada@example.com")
                .orElseThrow();

        assertThat(user.passwordHash())
                .startsWith("$argon2id$")
                .isNotEqualTo(PASSWORD);

        assertThat(result.getResponse().getContentAsString())
                .doesNotContainIgnoringCase("password")
                .doesNotContainIgnoringCase("hash");

        List<AuditEventRecord> events = jorm.auditEvent().findMany();

        assertThat(events).hasSize(1);
        assertThat(events.getFirst().type()).isEqualTo("USER_REGISTERED");
        assertThat(events.getFirst().subjectUserId()).isEqualTo(user.id());
        assertThat(events.getFirst().requestId()).isEqualTo(requestId);
    }

    @Test
    void duplicateEmailReturnsConflict() throws Exception {
        assertThat(register("ada@example.com", PASSWORD)
                .getResponse().getStatus()).isEqualTo(201);

        MvcResult duplicate = register(
                " ADA@EXAMPLE.COM ",
                PASSWORD);

        System.out.println("Status: " + duplicate.getResponse().getStatus());
        System.out.println("Body: " + duplicate.getResponse().getContentAsString());

        assertThat(duplicate.getResponse().getStatus()).isEqualTo(409);
        assertThat(jorm.user().count()).isEqualTo(1);
        assertThat(jorm.auditEvent().count()).isEqualTo(1);
    }

    @Test
    void concurrentRegistrationsAllowOnlyOneAccount() throws Exception {
        int requestCount = 20;

        try (ExecutorService executor = Executors.newFixedThreadPool(requestCount)) {

            List<Future<Integer>> futures = new ArrayList<>();

            for (int i = 0; i < requestCount; i++) {
                futures.add(executor.submit(() -> mockMvc.perform(post(REGISTER_URL)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registrationJson(
                                "concurrent@example.com",
                                PASSWORD)))
                        .andReturn()
                        .getResponse()
                        .getStatus()));
            }

            List<Integer> statuses = new ArrayList<>();

            for (Future<Integer> future : futures) {
                statuses.add(future.get());
            }

            assertThat(statuses)
                    .filteredOn(status -> status == 201)
                    .hasSize(1);

            assertThat(statuses)
                    .filteredOn(status -> status == 409)
                    .hasSize(19);
        }

        assertThat(jorm.user().count()).isEqualTo(1);
        assertThat(jorm.auditEvent().count()).isEqualTo(1);
    }

    @Test
    void weakPasswordDoesNotCreateUser() throws Exception {
        MvcResult result = register(
                "weak@example.com",
                "password");

        assertThat(result.getResponse().getStatus()).isEqualTo(400);

        var body = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(body.at("/error/code").stringValue())
                .isEqualTo("WEAK_PASSWORD");

        assertThat(jorm.user().count()).isZero();
        assertThat(jorm.auditEvent().count()).isZero();
    }

    @Test
    void invalidEmailsDoNotCreateUsers() throws Exception {
        List<String> invalidEmails = List.of(
                "",
                "   ",
                "not-an-email",
                "@example.com",
                "ada@",
                "ada example@example.com",
                "ada\n@example.com");

        for (int i = 0; i < invalidEmails.size(); i++) {
            MvcResult result = register(
                    invalidEmails.get(i),
                    PASSWORD);

            assertThat(result.getResponse().getStatus())
                    .as("Invalid email: %s", invalidEmails.get(i))
                    .isEqualTo(400);

            var body = objectMapper.readTree(
                    result.getResponse().getContentAsString());

            assertThat(body.at("/error/code").stringValue())
                    .isEqualTo("VALIDATION_FAILED");
        }

        assertThat(jorm.user().count()).isZero();
        assertThat(jorm.auditEvent().count()).isZero();
    }

    @Test
    void malformedJsonReturnsMalformedBody() throws Exception {
        MvcResult result = mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{invalid-json"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);

        var body = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(body.at("/error/code").stringValue())
                .isEqualTo("MALFORMED_BODY");
    }

    @Test
    void unsupportedContentTypeReturns415() throws Exception {
        MvcResult result = mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.TEXT_PLAIN)
                .content("not-json"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(415);

        var body = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(body.at("/error/code").stringValue())
                .isEqualTo("UNSUPPORTED_MEDIA_TYPE");
    }

    @Test
    void unsupportedMethodReturns405() throws Exception {
        MvcResult result = mockMvc.perform(get(REGISTER_URL))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(405);

        var body = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(body.at("/error/code").stringValue())
                .isEqualTo("METHOD_NOT_ALLOWED");
    }

    @Test
    void auditFailureRollsBackUserCreation() {
        AuditService failingAuditService = new AuditService(
                JsonMapper.builder().build(),
                auditEmailHasher) {
            @Override
            public void record(
                    JormClient tx,
                    UUID userId,
                    RequestContext context) {
                throw new IllegalStateException("Simulated audit failure");
            }
        };

        RegistrationService service = new RegistrationService(
                jorm,
                passwordHasher,
                passwordPolicy,
                failingAuditService);

        assertThatThrownBy(() -> service.register(
                new RegisterRequest("atomic@example.com", PASSWORD),
                new RequestContext("atomic-test", "127.0.0.1", "test"))).isInstanceOf(IllegalStateException.class);

        assertThat(jorm.user().count()).isZero();
        assertThat(jorm.auditEvent().count()).isZero();
    }

    @Test
    void registrationDoesNotLogPasswordOrHash() throws Exception {
        Logger rootLogger = (Logger) LoggerFactory.getLogger(
                Logger.ROOT_LOGGER_NAME);

        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        rootLogger.addAppender(appender);

        try {
            MvcResult result = register("logs@example.com", PASSWORD);

            assertThat(result.getResponse().getStatus()).isEqualTo(201);

            UserRecord user = jorm.user()
                    .findByEmail("logs@example.com")
                    .orElseThrow();

            String logs = appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .collect(Collectors.joining("\n"));

            assertThat(logs)
                    .doesNotContain(PASSWORD)
                    .doesNotContain(user.passwordHash());
        } finally {
            rootLogger.detachAppender(appender);
            appender.stop();
        }
    }
}
