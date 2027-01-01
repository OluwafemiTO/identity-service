
package dev.femi.identity.auth;

import java.time.Instant;
import java.util.UUID;

public record RegisterResponse(
        UUID id,
        String email,
        Instant createdAt) {
    @Override
    public String toString() {
        return "RegisterResponse[id=" + id + ", email=[REDACTED], createdAt=" + createdAt + "]";
    }
}
