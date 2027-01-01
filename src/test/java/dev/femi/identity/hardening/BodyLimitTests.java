
package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MvcResult;

import dev.femi.identity.support.IntegrationTestSupport;

class BodyLimitTests extends IntegrationTestSupport {

    private static final String REGISTER_URL = "/v1/auth/register";

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void cleanDatabase() {
        jdbcTemplate.execute("TRUNCATE TABLE audit_events, users CASCADE");
    }

    @Test
    void declaredOversizedBodyReturns413WithoutCreatingUser()
            throws Exception {

        byte[] body = new byte[8193];

        MvcResult result = mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(413);
        assertThat(result.getResponse().getHeader("Connection"))
                .isEqualToIgnoringCase("close");

        var response = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(response.at("/error/code").stringValue())
                .isEqualTo("PAYLOAD_TOO_LARGE");

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM users", Integer.class)).isZero();

        assertThat(jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM audit_events", Integer.class)).isZero();
    }

    @Test
    void exactLimitBodyIsNotRejected()
            throws Exception {

        byte[] body = new byte[8192];

        MvcResult result = mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(body))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isNotEqualTo(413);
    }

    @Test
    void requestAfterOversizedBodyIsStillProcessed()
            throws Exception {

        mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content(new byte[8193]))
                .andReturn();

        MvcResult result = mockMvc.perform(post(REGISTER_URL)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{invalid-json"))
                .andReturn();

        assertThat(result.getResponse().getStatus()).isEqualTo(400);

        var response = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertThat(response.at("/error/code").stringValue())
                .isEqualTo("MALFORMED_BODY");
    }
}
