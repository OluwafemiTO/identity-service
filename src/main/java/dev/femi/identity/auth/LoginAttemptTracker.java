package dev.femi.identity.auth;

import java.util.UUID;

import org.springframework.stereotype.Component;

import dev.femi.identity.db.JormClient;

@Component
public class LoginAttemptTracker {

    public int incrementFailureCount(JormClient tx, UUID userId) {
        return tx.user()
                .update(userId, update ->
                        update.incrementFailedLoginCount(1))
                .failedLoginCount();
    }
}