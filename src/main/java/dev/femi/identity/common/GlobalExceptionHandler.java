package dev.femi.identity.common;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.beans.TypeMismatchException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.HttpMediaTypeNotAcceptableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.ServletRequestBindingException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Turns every exception thrown inside a controller into the error envelope.
 *
 * Errors raised before MVC runs (Spring Security 401/403, the body size
 * filter) are written by their own components with the same envelope.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private String getRequestId() {
        String requestId = MDC.get(RequestIdContext.MDC_KEY);
        return requestId != null ? requestId : "unknown";
    }

    private ResponseEntity<ApiError> buildResponse(ErrorCode errorCode) {
        return respond(errorCode, errorCode.getMessage());
    }

    /**
     * The one place a response entity is built. The content type is set
     * explicitly: without it, a client sending "Accept: text/plain" would make
     * Spring fail to negotiate a format for the error body itself.
     */
    private ResponseEntity<ApiError> respond(ErrorCode errorCode, String message) {
        return ResponseEntity
                .status(errorCode.getStatus())
                .contentType(MediaType.APPLICATION_JSON)
                .body(ApiError.of(errorCode, getRequestId(), message));
    }

    // Application exceptions
    @ExceptionHandler(ApiException.class)
    public ResponseEntity<ApiError> handleApiException(ApiException exception) {
        ErrorCode errorCode = exception.getErrorCode();

        // ApiException messages are static, safe text (for example the
        // password policy's "Password is too short"). Never put user input or
        // internal detail in one.
        String message = exception.getMessage() != null
                ? exception.getMessage()
                : errorCode.getMessage();

        ResponseEntity.BodyBuilder response = ResponseEntity
                .status(errorCode.getStatus())
                .contentType(MediaType.APPLICATION_JSON);

        if (errorCode == ErrorCode.SERVICE_BUSY) {
            response.header(HttpHeaders.RETRY_AFTER, "1");
        }

        return response.body(ApiError.of(errorCode, getRequestId(), message));
    }

    // DTO validation failures
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiError> handleValidation(
            MethodArgumentNotValidException ex) {
        List<String> fields = ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .map(error -> error.getField())
                .distinct()
                .sorted()
                .toList();

        return respond(
                ErrorCode.VALIDATION_FAILED,
                "Validation failed for fields: " + String.join(", ", fields));
    }

    // Controller method parameter validation
    @ExceptionHandler(HandlerMethodValidationException.class)
    public ResponseEntity<ApiError> handleMethodValidation(
            HandlerMethodValidationException ex) {
        List<String> parameters = ex.getParameterValidationResults()
                .stream()
                .map(result -> result.getMethodParameter().getParameterName())
                .filter(name -> name != null)
                .distinct()
                .sorted()
                .toList();

        String message = parameters.isEmpty()
                ? ErrorCode.VALIDATION_FAILED.getMessage()
                : "Validation failed for fields: " + String.join(", ", parameters);

        return respond(ErrorCode.VALIDATION_FAILED, message);
    }

    // Missing or malformed request parameters and headers (names only, never values)
    @ExceptionHandler({
            ServletRequestBindingException.class,
            TypeMismatchException.class
    })
    public ResponseEntity<ApiError> handleBadRequestParameters(Exception ex) {
        return buildResponse(ErrorCode.VALIDATION_FAILED);
    }

    // Malformed JSON or unreadable request body
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiError> handleMalformedBody(
            HttpMessageNotReadableException ex) {

        Throwable cause = ex;

        while (cause != null) {
            if (cause instanceof RequestBodyTooLargeException) {
                return buildResponse(ErrorCode.PAYLOAD_TOO_LARGE);
            }

            cause = cause.getCause();
        }

        return buildResponse(ErrorCode.MALFORMED_BODY);
    }

    // Unsupported Content-Type
    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<ApiError> handleUnsupportedMediaType(
            HttpMediaTypeNotSupportedException ex) {
        return buildResponse(ErrorCode.UNSUPPORTED_MEDIA_TYPE);
    }

    // The client's Accept header asks for something we cannot produce
    @ExceptionHandler(HttpMediaTypeNotAcceptableException.class)
    public ResponseEntity<ApiError> handleNotAcceptable(
            HttpMediaTypeNotAcceptableException ex) {
        return buildResponse(ErrorCode.NOT_ACCEPTABLE);
    }

    // Unsupported HTTP method
    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<ApiError> handleMethodNotAllowed(
            HttpRequestMethodNotSupportedException ex) {
        return buildResponse(ErrorCode.METHOD_NOT_ALLOWED);
    }

    // Unknown endpoint
    @ExceptionHandler({
            NoResourceFoundException.class,
            NoHandlerFoundException.class
    })
    public ResponseEntity<ApiError> handleNotFound(Exception ex) {
        return buildResponse(ErrorCode.NOT_FOUND);
    }

    /**
     * Security exceptions must NOT be answered here. Rethrowing hands them
     * back to Spring Security, whose entry point and denied handler produce
     * the 401 and 403. Without this, the catch-all below would turn a denied
     * request into a 500.
     */
    @ExceptionHandler({
            AccessDeniedException.class,
            AuthenticationException.class
    })
    public void rethrowSecurityException(RuntimeException ex) {
        throw ex;
    }

    // Unexpected exceptions
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiError> handleUnexpectedException(Exception ex) {
        log.error(
                "Unhandled exception. requestId={}",
                getRequestId(),
                ex);

        return buildResponse(ErrorCode.INTERNAL_SERVER_ERROR);
    }
}
