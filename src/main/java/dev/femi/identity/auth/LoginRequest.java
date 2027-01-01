package dev.femi.identity.auth;

import jakarta.validation.constraints.Size;

public record LoginRequest(
        String email,

        @Size(max = 1000) String password) {

    @Override
    public String toString() {
        return "LoginRequest[email=" + email + ", password=[REDACTED]]";
    }
}