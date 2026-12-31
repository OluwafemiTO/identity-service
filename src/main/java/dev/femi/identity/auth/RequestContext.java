
package dev.femi.identity.auth;

public record RequestContext(
        String requestId,
        String ipAddress,
        String userAgent
) {}
