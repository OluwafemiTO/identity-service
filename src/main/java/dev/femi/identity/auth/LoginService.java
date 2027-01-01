
package dev.femi.identity.auth;

import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import dev.femi.identity.audit.AuditService;
import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;
import dev.femi.identity.db.JormClient;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.user.EmailNormalizer;
import dev.femi.identity.user.UserRecord;
import dev.femi.identity.user.UserStatus;
import dev.jorm.runtime.NotFoundException;

@Service
public class LoginService {

    private static final Logger log = LoggerFactory.getLogger(LoginService.class);

    private final JormClient db;
    private final PasswordHasher passwordHasher;
    private final LoginAttemptTracker attemptTracker;
    private final LockoutProperties lockoutProperties;
    private final AuditService auditService;
    private final Clock clock;

    public LoginService(
            JormClient db,
            PasswordHasher passwordHasher,
            LoginAttemptTracker attemptTracker,
            LockoutProperties lockoutProperties,
            AuditService auditService,
            Clock clock) {
        this.db = db;
        this.passwordHasher = passwordHasher;
        this.attemptTracker = attemptTracker;
        this.lockoutProperties = lockoutProperties;
        this.auditService = auditService;
        this.clock = clock;
    }

    public LoginResponse login(
            LoginRequest request,
            RequestContext context) {
        String password = request.password() == null
                ? ""
                : request.password();

        String email;

        try {
            email = EmailNormalizer.normalize(request.email());
        } catch (ApiException exception) {
            if (exception.getErrorCode() != ErrorCode.VALIDATION_FAILED) {
                throw exception;
            }

            passwordHasher.burnVerify(password);

            recordUnknownEmailFailure(request.email(), context);

            throw invalidCredentials();
        }

        Optional<UserRecord> result = db.user().findByEmail(email);

        if (result.isEmpty()) {
            passwordHasher.burnVerify(password);

            recordUnknownEmailFailure(email, context);

            throw invalidCredentials();
        }

        UserRecord user = result.get();
        Instant now = clock.instant();

        if (user.lockedUntil() != null
                && user.lockedUntil().isAfter(now)) {
            passwordHasher.burnVerify(password);

            recordKnownFailure(user.id(), "LOCKED", context);

            throw invalidCredentials();
        }

        if (user.status() != UserStatus.ACTIVE) {
            passwordHasher.burnVerify(password);

            recordKnownFailure(user.id(), "NOT_ACTIVE", context);

            throw invalidCredentials();
        }

        if (!passwordHasher.verify(password, user.passwordHash())) {
            recordWrongPassword(user.id(), context);

            throw invalidCredentials();
        }

        final String replacementHash;

        if (passwordHasher.needsRehash(user.passwordHash())) {
            String newHash = null;

            try {
                newHash = passwordHasher.hash(password);
            } catch (ApiException exception) {
                if (exception.getErrorCode() != ErrorCode.SERVICE_BUSY) {
                    throw exception;
                }

                log.warn(
                        "Skipping password rehash because hash capacity is unavailable");
            }

            replacementHash = newHash;
        } else {
            replacementHash = null;
        }

        try {
            UserRecord updatedUser = db.transaction(tx -> {
                UserRecord updated = tx.user().update(
                        user.id(),
                        update -> {
                            update.failedLoginCount(0);
                            update.lockedUntil(null);
                            update.lastLoginAt(now);

                            if (replacementHash != null) {
                                update.passwordHash(replacementHash);
                            }
                        });

                auditService.recordLoginSucceeded(
                        tx,
                        updated.id(),
                        context);

                return updated;
            });

            return new LoginResponse(
                    updatedUser.id(),
                    updatedUser.email(),
                    updatedUser.status());

        } catch (NotFoundException exception) {
            throw invalidCredentials();
        }
    }

    private void recordUnknownEmailFailure(
            String attemptedEmail,
            RequestContext context) {
        db.transaction(tx -> {
            auditService.recordLoginFailed(
                    tx,
                    null,
                    attemptedEmail == null ? "" : attemptedEmail,
                    "UNKNOWN_EMAIL",
                    context);

            return null;
        });
    }

    private void recordKnownFailure(
            UUID userId,
            String reason,
            RequestContext context) {
        db.transaction(tx -> {
            auditService.recordLoginFailed(
                    tx,
                    userId,
                    null,
                    reason,
                    context);

            return null;
        });
    }

    private void recordWrongPassword(
            UUID userId,
            RequestContext context) {
        try {
            db.transaction(tx -> {
                int failureCount = attemptTracker.incrementFailureCount(
                        tx,
                        userId);

                boolean locked = failureCount >= lockoutProperties.getThreshold();

                if (locked) {
                    Instant lockedUntil = clock.instant().plus(
                            LockoutPolicy.durationForFailure(
                                    failureCount,
                                    lockoutProperties));

                    tx.user().update(
                            userId,
                            update -> update.lockedUntil(lockedUntil));
                }

                auditService.recordLoginFailed(
                        tx,
                        userId,
                        null,
                        "WRONG_PASSWORD",
                        context);

                if (locked) {
                    auditService.recordAccountLocked(
                            tx,
                            userId,
                            context);
                }

                return null;
            });
        } catch (NotFoundException exception) {
            // The account was deleted during the login attempt.
        }
    }

    private ApiException invalidCredentials() {
        return new ApiException(ErrorCode.INVALID_CREDENTIALS);
    }
}
