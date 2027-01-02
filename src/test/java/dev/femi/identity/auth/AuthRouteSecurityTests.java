package dev.femi.identity.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import dev.femi.identity.support.IntegrationTestSupport;
import tools.jackson.databind.JsonNode;

class AuthRouteSecurityTests extends IntegrationTestSupport {

    @Test
    void loginAndRegistrationPathsArePublicButOtherAuthPathsAreDenied()
            throws Exception {

        mockMvc.perform(get("/v1/auth/login"))
                .andExpect(status().isMethodNotAllowed());

        mockMvc.perform(get("/v1/auth/register"))
                .andExpect(status().isMethodNotAllowed());

        mockMvc.perform(post("/v1/auth/forgot-password")
                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void everyUnlistedPathIsDeniedByDefaultWithTheErrorEnvelope()
            throws Exception {

        // A new endpoint must be denied until someone deliberately permits it.
        for (String path : new String[] {
                "/",
                "/anything",
                "/v1/unknown",
                "/v1/private/anything",
                "/error"
        }) {
            MvcResult result = mockMvc.perform(get(path))
                    .andExpect(status().isUnauthorized())
                    .andExpect(content().contentTypeCompatibleWith(
                            MediaType.APPLICATION_JSON))
                    .andReturn();

            JsonNode body = objectMapper.readTree(
                    result.getResponse().getContentAsString());

            assertEquals(
                    "UNAUTHORIZED",
                    body.path("error").path("code").stringValue(),
                    path);
        }
    }
}
