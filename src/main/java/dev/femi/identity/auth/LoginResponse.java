package dev.femi.identity.auth;

import java.util.UUID;

import dev.femi.identity.user.UserStatus;

public record LoginResponse(
        UUID id,
        String email,
        UserStatus status
) {
    // replaced by the token response in Stage 2
}