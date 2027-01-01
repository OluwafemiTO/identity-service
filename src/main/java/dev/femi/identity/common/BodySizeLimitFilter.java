package dev.femi.identity.common;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import tools.jackson.databind.ObjectMapper;

import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class BodySizeLimitFilter extends OncePerRequestFilter {

    private final HttpRequestProperties properties;
    private final ObjectMapper objectMapper;

    public BodySizeLimitFilter(
            HttpRequestProperties properties,
            ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            jakarta.servlet.FilterChain filterChain)
            throws ServletException, IOException {

        long limit = properties.getMaxRequestBodySize();
        long contentLength = request.getContentLengthLong();

        if (contentLength > limit) {
            writePayloadTooLarge(response);
            return;
        }

        HttpServletRequest wrappedRequest = new LimitedBodyRequest(request, limit);

        filterChain.doFilter(wrappedRequest, response);
    }

    private void writePayloadTooLarge(
            HttpServletResponse response) throws IOException {

        String requestId = MDC.get(RequestIdContext.MDC_KEY);

        response.setStatus(ErrorCode.PAYLOAD_TOO_LARGE.getStatus().value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader("Connection", "close");

        objectMapper.writeValue(
                response.getOutputStream(),
                ApiError.of(
                        ErrorCode.PAYLOAD_TOO_LARGE,
                        requestId != null ? requestId : "unknown"));
    }

    private static class LimitedBodyRequest
            extends HttpServletRequestWrapper {

        private final ServletInputStream inputStream;

        LimitedBodyRequest(HttpServletRequest request, long limit)
                throws IOException {
            super(request);
            this.inputStream = new LimitedServletInputStream(
                    request.getInputStream(), limit);
        }

        @Override
        public ServletInputStream getInputStream() {
            return inputStream;
        }

        @Override
        public BufferedReader getReader() throws IOException {
            String encoding = getCharacterEncoding();

            java.nio.charset.Charset charset = encoding != null
                    ? java.nio.charset.Charset.forName(encoding)
                    : StandardCharsets.UTF_8;

            return new BufferedReader(
                    new java.io.InputStreamReader(inputStream, charset));
        }
    }

    private static class LimitedServletInputStream
            extends ServletInputStream {

        private final ServletInputStream delegate;
        private final long limit;
        private long bytesRead;

        LimitedServletInputStream(
                ServletInputStream delegate,
                long limit) {
            this.delegate = delegate;
            this.limit = limit;
        }

        @Override
        public int read() throws IOException {
            if (bytesRead >= limit) {
                int extra = delegate.read();

                if (extra == -1) {
                    return -1;
                }

                throw new RequestBodyTooLargeException();
            }

            int value = delegate.read();

            if (value != -1) {
                bytesRead++;
            }

            return value;
        }

        @Override
        public int read(byte[] buffer, int offset, int length)
                throws IOException {

            if (length == 0) {
                return 0;
            }

            if (bytesRead >= limit) {
                return read() == -1 ? -1 : 0;
            }

            int allowed = (int) Math.min(
                    length,
                    limit - bytesRead);

            int count = delegate.read(buffer, offset, allowed);

            if (count > 0) {
                bytesRead += count;
            }

            return count;
        }

        @Override
        public boolean isFinished() {
            return delegate.isFinished();
        }

        @Override
        public boolean isReady() {
            return delegate.isReady();
        }

        @Override
        public void setReadListener(ReadListener listener) {
            delegate.setReadListener(listener);
        }
    }
}