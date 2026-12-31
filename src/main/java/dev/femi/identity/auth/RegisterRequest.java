
package dev.femi.identity.auth;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record RegisterRequest(

        @NotNull
        @Size(max = 320)
        String email,

        @NotNull
        @Size(max = 1000)
        String password

) {
    @Override
    public String toString() {
        return "RegisterRequest[REDACTED]";
    }
}
