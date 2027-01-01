package dev.femi.identity.auth;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import dev.femi.identity.support.IntegrationTestSupport;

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
}
