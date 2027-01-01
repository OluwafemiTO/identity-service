package dev.femi.identity.common;

public class RequestBodyTooLargeException extends RuntimeException {

    public RequestBodyTooLargeException() {
        super("Request body exceeds the allowed size");
    }
}