package dev.femi.identity.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;

import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;

import dev.femi.identity.support.IntegrationTestSupport;

class LoginLoggingTests extends IntegrationTestSupport {

    private static final String EMAIL = "ada@example.com";
    private static final String PASSWORD = "Mango!River-Quartz-9281";

    @Autowired
    private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    @Test
    void loginDoesNotLogPasswordsHashesOrAttemptedEmails() throws Exception {
        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(EMAIL, PASSWORD))))
                .andExpect(status().isCreated());

        String storedHash = jdbcTemplate.queryForObject(
                "SELECT password_hash FROM users WHERE email = ?",
                String.class,
                EMAIL);

        Logger loginLogger = (Logger) LoggerFactory.getLogger(LoginService.class);
        Logger requestLogger = (Logger) LoggerFactory.getLogger(
                dev.femi.identity.common.RequestIdFilter.class);

        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();

        loginLogger.addAppender(appender);
        requestLogger.addAppender(appender);

        try {
            String attemptedEmail = "unknown@example.com";
            String attemptedPassword = "Never-Log-This-Password-9281";

            mockMvc.perform(post("/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new LoginRequest(attemptedEmail, attemptedPassword))))
                    .andExpect(status().isUnauthorized());

            mockMvc.perform(post("/v1/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(
                            new LoginRequest(EMAIL, attemptedPassword))))
                    .andExpect(status().isUnauthorized());

            String logs = appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .reduce("", (left, right) -> left + "\n" + right);

            assertThat(logs)
                    .doesNotContain(PASSWORD)
                    .doesNotContain(attemptedPassword)
                    .doesNotContain(storedHash)
                    .doesNotContain(attemptedEmail)
                    .doesNotContain(EMAIL);

        } finally {
            loginLogger.detachAppender(appender);
            requestLogger.detachAppender(appender);
            appender.stop();
        }
    }
}