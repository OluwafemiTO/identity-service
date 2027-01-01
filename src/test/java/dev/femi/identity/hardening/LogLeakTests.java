package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import dev.femi.identity.auth.LoginRequest;
import dev.femi.identity.auth.RegisterRequest;
import dev.femi.identity.support.IntegrationTestSupport;
import dev.femi.identity.user.UserRecord;
import dev.femi.identity.db.JormClient;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;

class LogLeakTests extends IntegrationTestSupport {

    private static final String PASSWORD = "Mango!River-Quartz-9281";

    private static final String WRONG_PASSWORD = "Wrong-Password-9281";

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private JormClient jorm;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    @Test
    void authenticationFlowsNeverLogCredentialsOrSensitivePayloads()
            throws Exception {

        Logger root = (Logger) LoggerFactory.getLogger(
                Logger.ROOT_LOGGER_NAME);

        List<Logger> loggers = List.of(
                root,
                (Logger) LoggerFactory.getLogger("dev.femi"),
                (Logger) LoggerFactory.getLogger("org.springframework.web"),
                (Logger) LoggerFactory.getLogger("org.springframework.security"));

        List<Level> previousLevels = new ArrayList<>();

        for (Logger logger : loggers) {
            previousLevels.add(logger.getLevel());
            logger.setLevel(Level.DEBUG);
        }

        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        root.addAppender(appender);

        String email = "log-leak@example.com";
        String unknownEmail = "unknown-log-leak@example.com";

        String malformedBody = "{\"email\":\"" + email + "\",\"password\":\""
                + PASSWORD + "\"";

        String oversizedBody = "{\"password\":\"" + PASSWORD
                + "\",\"padding\":\"" + "x".repeat(8300) + "\"}";

        try {
            // Successful registration.
            mockMvc.perform(post("/v1/auth/register")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new RegisterRequest(email, PASSWORD))))
                    .andExpect(status().isCreated());

            // Duplicate registration.
            mockMvc.perform(post("/v1/auth/register")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new RegisterRequest(email, PASSWORD))))
                    .andExpect(status().isConflict());

            // Weak password.
            mockMvc.perform(post("/v1/auth/register")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new RegisterRequest(
                                    "weak-log-leak@example.com",
                                    "password"))))
                    .andExpect(status().isBadRequest());

            // Successful login.
            mockMvc.perform(post("/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new LoginRequest(email, PASSWORD))))
                    .andExpect(status().isOk());

            // Wrong password.
            mockMvc.perform(post("/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new LoginRequest(email, WRONG_PASSWORD))))
                    .andExpect(status().isUnauthorized());

            // Unknown email.
            mockMvc.perform(post("/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new LoginRequest(unknownEmail, PASSWORD))))
                    .andExpect(status().isUnauthorized());

            // Locked account.
            jdbcTemplate.update(
                    """
                            UPDATE users
                            SET failed_login_count = 5,
                                locked_until = NOW() + INTERVAL '5 minutes'
                            WHERE email = ?
                            """,
                    email);

            mockMvc.perform(post("/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new LoginRequest(email, PASSWORD))))
                    .andExpect(status().isUnauthorized());

            // Malformed JSON containing a password.
            mockMvc.perform(post("/v1/auth/register")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(malformedBody))
                    .andExpect(status().isBadRequest());

            // Oversized JSON containing a password.
            mockMvc.perform(post("/v1/auth/register")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(oversizedBody))
                    .andExpect(status().is(413));
                    
            UserRecord user = jorm.user()
                    .findByEmail(email)
                    .orElseThrow();

            String logs = appender.list.stream()
                    .map(this::completeLogEvent)
                    .collect(Collectors.joining("\n"));

            assertThat(logs)
                    .doesNotContain(PASSWORD)
                    .doesNotContain(WRONG_PASSWORD)
                    .doesNotContain(email)
                    .doesNotContain(unknownEmail)
                    .doesNotContain("weak-log-leak@example.com")
                    .doesNotContain(user.passwordHash())
                    .doesNotContain("$argon2id$")
                    .doesNotContain(malformedBody)
                    .doesNotContain(oversizedBody);

        } finally {
            root.detachAppender(appender);
            appender.stop();

            for (int i = 0; i < loggers.size(); i++) {
                loggers.get(i).setLevel(previousLevels.get(i));
            }
        }
    }

    private String completeLogEvent(ILoggingEvent event) {
        StringBuilder result = new StringBuilder();

        result.append(event.getFormattedMessage());

        if (event.getArgumentArray() != null) {
            for (Object argument : event.getArgumentArray()) {
                result.append('\n').append(argument);
            }
        }

        if (event.getThrowableProxy() != null) {
            result.append('\n')
                    .append(ThrowableProxyUtil.asString(
                            event.getThrowableProxy()));
        }

        return result.toString();
    }
}