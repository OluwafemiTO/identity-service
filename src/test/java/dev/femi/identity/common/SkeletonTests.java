
package dev.femi.identity.common;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.utility.TestcontainersConfiguration;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class SkeletonTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    // 1. Context starts against the Testcontainers PostgreSQL database.
    @Test
    void contextLoads() {
    }

    // 2. Unknown paths return 404 with matching request IDs.
    @Test
    void unknownPathReturns404WithRequestId() throws Exception {
        String requestId = "unknown-path-test-123";

        MvcResult result = mockMvc.perform(
                get("/v1/auth/nothing")
                        .header("x-request-id", requestId))
                .andExpect(status().isNotFound())
                .andReturn();

        assertEnvelopeRequestIdMatchesHeader(result);
    }

    // 3. Valid IDs are echoed; invalid IDs are replaced.
    @Test
    void validRequestIdIsEchoed() throws Exception {
        String requestId = "client-request_123-ABC";

        MvcResult result = mockMvc.perform(
                get("/v1/auth/nothing")
                        .header("x-request-id", requestId))
                .andExpect(status().isNotFound())
                .andReturn();

        assertEquals(
                requestId,
                result.getResponse().getHeader("x-request-id"));
    }

    @Test
    void invalidRequestIdIsReplaced() throws Exception {
        String invalidRequestId = "invalid request id";

        MvcResult result = mockMvc.perform(
                get("/v1/auth/nothing")
                        .header("x-request-id", invalidRequestId))
                .andExpect(status().isNotFound())
                .andReturn();

        String responseId = result.getResponse()
                .getHeader("x-request-id");

        assertNotEquals(invalidRequestId, responseId);
        assertTrue(responseId != null && !responseId.isBlank());

        UUID.fromString(responseId);
    }

    // 4. Protected paths without credentials return 401.
    @Test
    void protectedPathWithoutCredentialsReturns401() throws Exception {
        MvcResult result = mockMvc.perform(
                get("/v1/private/test"))
                .andExpect(status().isUnauthorized())
                .andReturn();

        assertEnvelopeRequestIdMatchesHeader(result);
    }

    private void assertEnvelopeRequestIdMatchesHeader(
            MvcResult result) throws Exception {
        String responseId = result.getResponse()
                .getHeader("x-request-id");

        JsonNode body = objectMapper.readTree(
                result.getResponse().getContentAsString());

        assertEquals(
                responseId,
                body.path("error").path("requestId").stringValue());
    }
}
