package dev.femi.identity.common;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "identity.http")
public class HttpRequestProperties {

    private long maxRequestBodySize = 8192;

    public long getMaxRequestBodySize() {
        return maxRequestBodySize;
    }

    public void setMaxRequestBodySize(long maxRequestBodySize) {
        if (maxRequestBodySize < 1) {
            throw new IllegalArgumentException(
                    "identity.http.max-request-body-size must be positive");
        }

        this.maxRequestBodySize = maxRequestBodySize;
    }
}