
package dev.femi.identity.auth;

import java.sql.SQLException;

import org.springframework.stereotype.Service;

import dev.femi.identity.audit.AuditService;
import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;
import dev.femi.identity.db.JormClient;
import dev.femi.identity.password.PasswordHasher;
import dev.femi.identity.password.PasswordPolicy;
import dev.femi.identity.user.EmailNormalizer;
import dev.femi.identity.user.UserCreateInput;
import dev.femi.identity.user.UserRecord;
import dev.jorm.runtime.JormException;

@Service
public class RegistrationService {

    private final JormClient db;
    private final PasswordHasher passwordHasher;
    private final PasswordPolicy passwordPolicy;
    private final AuditService auditService;

    public RegistrationService(
            JormClient db,
            PasswordHasher passwordHasher,
            PasswordPolicy passwordPolicy,
            AuditService auditService
    ) {
        this.db = db;
        this.passwordHasher = passwordHasher;
        this.passwordPolicy = passwordPolicy;
        this.auditService = auditService;
    }

    public RegisterResponse register(
            RegisterRequest request,
            RequestContext context
    ) {
        String email = EmailNormalizer.normalize(request.email());

        String password = passwordPolicy.validate(
                request.password(),
                email
        );

        // Hash before opening the database transaction.
        String passwordHash = passwordHasher.hash(password);

        try {
            UserRecord user = db.transaction(tx -> {
                UserCreateInput input = UserCreateInput
                        .builder(email, passwordHash)
                        .build();

                UserRecord createdUser = tx.user().create(input);

                auditService.record(
                        tx,
                        createdUser.id(),
                        contextWithTruncatedUserAgent(context)
                );

                return createdUser;
            });

            return new RegisterResponse(
                    user.id(),
                    user.email(),
                    user.createdAt()
            );

        } catch (JormException exception) {
            if (isDuplicateKeyViolation(exception)) {
                throw new ApiException(
                        ErrorCode.EMAIL_ALREADY_REGISTERED
                );
            }

            throw exception;
        }
    }

    private boolean isDuplicateKeyViolation(Throwable exception) {
        Throwable current = exception;

        while (current != null) {
            if (current instanceof SQLException sqlException
                    && "23505".equals(sqlException.getSQLState())) {
                return true;
            }

            current = current.getCause();
        }

        return false;
    }

    private RequestContext contextWithTruncatedUserAgent(
            RequestContext context
    ) {
        String userAgent = context.userAgent();

        if (userAgent != null && userAgent.length() > 512) {
            userAgent = userAgent.substring(0, 512);
        }

        return new RequestContext(
                context.requestId(),
                context.ipAddress(),
                userAgent
        );
    }
}
