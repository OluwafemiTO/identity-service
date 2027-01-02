
package dev.femi.identity.common;

import org.springframework.http.HttpStatus;

public enum ErrorCode {

        VALIDATION_FAILED(
                        "VALIDATION_FAILED",
                        "Request validation failed",
                        HttpStatus.BAD_REQUEST),

        MALFORMED_BODY(
                        "MALFORMED_BODY",
                        "Request body is malformed",
                        HttpStatus.BAD_REQUEST),

        UNSUPPORTED_MEDIA_TYPE(
                        "UNSUPPORTED_MEDIA_TYPE",
                        "Unsupported media type",
                        HttpStatus.UNSUPPORTED_MEDIA_TYPE),

        METHOD_NOT_ALLOWED(
                        "METHOD_NOT_ALLOWED",
                        "HTTP method not allowed",
                        HttpStatus.METHOD_NOT_ALLOWED),

        NOT_FOUND(
                        "NOT_FOUND",
                        "Resource not found",
                        HttpStatus.NOT_FOUND),

        INTERNAL_SERVER_ERROR(
                        "INTERNAL_SERVER_ERROR",
                        "An unexpected error occurred",
                        HttpStatus.INTERNAL_SERVER_ERROR),

        UNAUTHORIZED(
                        "UNAUTHORIZED",
                        "Authentication is required",
                        HttpStatus.UNAUTHORIZED),

        FORBIDDEN(
                        "FORBIDDEN",
                        "Access is denied",
                        HttpStatus.FORBIDDEN),

        WEAK_PASSWORD(
                        "WEAK_PASSWORD",
                        "Password does not meet the security requirements",
                        HttpStatus.BAD_REQUEST),

        SERVICE_BUSY(
                        "SERVICE_BUSY",
                        "Password service is temporarily busy. Please try again.",
                        HttpStatus.SERVICE_UNAVAILABLE),
        EMAIL_ALREADY_REGISTERED(
                        "EMAIL_ALREADY_REGISTERED",
                        "An account with this email already exists",
                        HttpStatus.CONFLICT),
        INVALID_CREDENTIALS("INVALID_CREDENTIALS",
                        "Invalid email or password",
                        HttpStatus.UNAUTHORIZED),
        PAYLOAD_TOO_LARGE(
                        "PAYLOAD_TOO_LARGE",
                        "Request body exceeds the allowed size",
                        HttpStatus.CONTENT_TOO_LARGE),
        NOT_ACCEPTABLE(
                        "NOT_ACCEPTABLE",
                        "Requested response format is not supported",
                        HttpStatus.NOT_ACCEPTABLE);

        private final String code;
        private final String message;
        private final HttpStatus status;

        ErrorCode(String code, String message, HttpStatus status) {
                this.code = code;
                this.message = message;
                this.status = status;
        }

        public String getCode() {
                return code;
        }

        public String getMessage() {
                return message;
        }

        public HttpStatus getStatus() {
                return status;
        }
}
