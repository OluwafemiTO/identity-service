
package dev.femi.identity.common;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

@RestControllerAdvice
public class GlobalExceptionHandler {

        private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

        private String getRequestId() {
                String requestId = MDC.get(RequestIdContext.MDC_KEY);
                return requestId != null ? requestId : "unknown";
        }

        private ResponseEntity<ApiError> buildResponse(ErrorCode errorCode) {
                return ResponseEntity
                                .status(errorCode.getStatus())
                                .body(ApiError.of(errorCode, getRequestId()));
        }

        // Application exceptions
        @ExceptionHandler(ApiException.class)
        public ResponseEntity<ApiError> handleApiException(ApiException exception) {
                ErrorCode errorCode = exception.getErrorCode();

                ResponseEntity.BodyBuilder response = ResponseEntity
                                .status(errorCode.getStatus());

                if (errorCode == ErrorCode.SERVICE_BUSY) {
                        response.header(HttpHeaders.RETRY_AFTER, "1");
                }

                return response.body(ApiError.of(
                                errorCode,
                                MDC.get("requestId")));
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

                String message = "Validation failed for fields: "
                                + String.join(", ", fields);

                return ResponseEntity
                                .badRequest()
                                .body(ApiError.of(
                                                ErrorCode.VALIDATION_FAILED,
                                                getRequestId(),
                                                message));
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
                                : "Validation failed for fields: "
                                                + String.join(", ", parameters);

                return ResponseEntity
                                .badRequest()
                                .body(ApiError.of(
                                                ErrorCode.VALIDATION_FAILED,
                                                getRequestId(),
                                                message));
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

        // Unexpected exceptions
        @ExceptionHandler(Exception.class)
        public ResponseEntity<ApiError> handleUnexpectedException(
                        Exception ex) {
                log.error(
                                "Unhandled exception. requestId={}",
                                getRequestId(),
                                ex);

                return buildResponse(ErrorCode.INTERNAL_SERVER_ERROR);
        }
}
