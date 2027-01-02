package dev.femi.identity.hardening;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import dev.femi.identity.support.IntegrationTestSupport;
import tools.jackson.databind.JsonNode;

class AcceptHeaderTests extends IntegrationTestSupport {

    /**
     * A client that only accepts a format we do not produce must get a 406 in
     * the normal JSON envelope, never a 500 and never an empty body.
     */
    @Test
    void unacceptableAcceptHeaderReturns406InTheErrorEnvelope() throws Exception {
        for (String path : new String[] {
                "/v1/auth/login",
                "/v1/auth/register"
        }) {
            MvcResult result = mockMvc.perform(post(path)
                    .contentType(MediaType.APPLICATION_JSON)
                    .accept(MediaType.TEXT_PLAIN)
                    .content("{\"email\":\"ada@example.com\",\"password\":\"x\"}"))
                    .andExpect(status().isNotAcceptable())
                    .andExpect(content().contentTypeCompatibleWith(
                            MediaType.APPLICATION_JSON))
                    .andReturn();

            JsonNode body = objectMapper.readTree(
                    result.getResponse().getContentAsString());

            assertEquals(
                    "NOT_ACCEPTABLE",
                    body.path("error").path("code").stringValue(),
                    path);
            assertEquals(
                    result.getResponse().getHeader("x-request-id"),
                    body.path("error").path("requestId").stringValue(),
                    path);
        }
    }
}
