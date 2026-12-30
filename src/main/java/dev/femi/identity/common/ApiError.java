
package dev.femi.identity.common;

public record ApiError(ErrorDetails error) {

    public record ErrorDetails(
            String code,
            String message,
            String requestId) {
    }

    public static ApiError of(ErrorCode code, String requestId) {
        return new ApiError(
                new ErrorDetails(
                        code.getCode(),
                        code.getMessage(),
                        requestId));
    }

    public static ApiError of(
            ErrorCode code,
            String requestId,
            String message) {
        return new ApiError(
                new ErrorDetails(
                        code.getCode(),
                        message,
                        requestId));
    }
}
