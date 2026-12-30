
package dev.femi.identity.common;

public final class RequestIdContext {

    public static final String MDC_KEY = "requestId";
    public static final String HEADER_NAME = "x-request-id";

    private RequestIdContext() {}
}
