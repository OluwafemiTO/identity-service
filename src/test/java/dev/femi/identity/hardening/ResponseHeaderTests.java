
package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MvcResult;

import dev.femi.identity.auth.LoginRequest;
import dev.femi.identity.auth.RegisterRequest;
import dev.femi.identity.support.IntegrationTestSupport;

class ResponseHeaderTests extends IntegrationTestSupport {

    private static final String EMAIL = "headers@example.com";
    private static final String PASSWORD = "Mango!River-Quartz-9281";

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    private void assertSecureHeaders(MvcResult result) {
        var response = result.getResponse();

        assertThat(response.getHeader("Cache-Control"))
                .contains("no-store");

        assertThat(response.getHeader("X-Content-Type-Options"))
                .isEqualToIgnoringCase("nosniff");

        assertThat(response.getHeader("Set-Cookie"))
                .isNull();

        String server = response.getHeader("Server");

        assertThat(server == null || !server.toLowerCase(
                java.util.Locale.ROOT).contains("tomcat"))
                .isTrue();
    }

    @Test
    void registrationResponseHasSecureHeaders() throws Exception {
        MvcResult result = mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(EMAIL, PASSWORD))))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(201);
        assertSecureHeaders(result);
    }

    @Test
    void successfulLoginResponseHasSecureHeaders() throws Exception {
        mockMvc.perform(post("/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new RegisterRequest(EMAIL, PASSWORD))));

        MvcResult result = mockMvc.perform(post("/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, PASSWORD))))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertSecureHeaders(result);
    }

    @Test
    void failedLoginResponseHasSecureHeaders() throws Exception {
        MvcResult result = mockMvc.perform(post("/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        new LoginRequest(EMAIL, PASSWORD))))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertSecureHeaders(result);
    }

    @Test
    void unauthorizedResponseHasSecureHeaders() throws Exception {
        MvcResult result = mockMvc.perform(get("/v1/auth/protected"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(401);
        assertSecureHeaders(result);
    }
}
