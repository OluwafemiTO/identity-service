
package dev.femi.identity.hardening;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import dev.femi.identity.common.BodySizeLimitFilter;
import dev.femi.identity.common.HttpRequestProperties;
import dev.femi.identity.common.RequestBodyTooLargeException;
import tools.jackson.databind.json.JsonMapper;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

class BodySizeLimitFilterTests {

    @Test
    void unknownLengthOversizedBodyThrowsException() throws Exception {
        MockHttpServletRequest original = new MockHttpServletRequest();
        original.setMethod("POST");
        original.setContent(new byte[8193]);

        HttpServletRequest request = new HttpServletRequestWrapper(original) {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };

        HttpRequestProperties properties = new HttpRequestProperties();
        BodySizeLimitFilter filter = new BodySizeLimitFilter(
                properties,
                JsonMapper.builder().build());

        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThatThrownBy(() -> filter.doFilter(
                request,
                response,
                (wrappedRequest, wrappedResponse) -> wrappedRequest.getInputStream()
                        .transferTo(java.io.OutputStream.nullOutputStream())))
                .isInstanceOf(RequestBodyTooLargeException.class);
    }

    @Test
    void requestBodyLimitMustBePositive() {
        HttpRequestProperties properties = new HttpRequestProperties();

        org.assertj.core.api.Assertions.assertThatThrownBy(
                () -> properties.setMaxRequestBodySize(0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(
                        "identity.http.max-request-body-size");

        org.assertj.core.api.Assertions.assertThatThrownBy(
                () -> properties.setMaxRequestBodySize(-1))
                .isInstanceOf(IllegalArgumentException.class);
    }

}
