package dev.femi.identity.audit;

import java.util.Map;
import java.util.UUID;

import tools.jackson.databind.json.JsonMapper;
import org.springframework.stereotype.Service;

import dev.femi.identity.auth.RequestContext;
import dev.femi.identity.db.JormClient;

@Service
public class AuditService {

    private final JsonMapper jsonMapper;
    private final AuditEmailHasher emailHasher;

    public AuditService(
            JsonMapper jsonMapper,
            AuditEmailHasher emailHasher) {
        this.jsonMapper = jsonMapper;
        this.emailHasher = emailHasher;
    }

    public void record(
            JormClient tx,
            UUID userId,
            RequestContext context) {
        tx.auditEvent().create(baseEvent(
                AuditEventType.USER_REGISTERED,
                userId,
                null,
                context).build());
    }

    public void recordLoginSucceeded(
            JormClient tx,
            UUID userId,
            RequestContext context) {
        tx.auditEvent().create(baseEvent(
                AuditEventType.LOGIN_SUCCEEDED,
                userId,
                null,
                context).build());
    }

    public void recordLoginFailed(
            JormClient tx,
            UUID userId,
            String attemptedEmail,
            String reason,
            RequestContext context) {
        String details = toJson(Map.of("reason", reason));

        boolean unknownEmail = userId == null;

        tx.auditEvent().create(baseEvent(
                AuditEventType.LOGIN_FAILED,
                userId,
                unknownEmail ? emailHasher.hash(attemptedEmail) : null,
                context).details(details).build());
    }

    public void recordAccountLocked(
            JormClient tx,
            UUID userId,
            RequestContext context) {
        tx.auditEvent().create(baseEvent(
                AuditEventType.ACCOUNT_LOCKED,
                userId,
                null,
                context).build());
    }

    private AuditEventCreateInput.Builder baseEvent(
            AuditEventType type,
            UUID userId,
            String attemptedEmailHash,
            RequestContext context) {
        String userAgent = context.userAgent();

        if (userAgent != null && userAgent.length() > 512) {
            userAgent = userAgent.substring(0, 512);
        }

        return AuditEventCreateInput.builder(type.name())
                .subjectUserId(userId)
                .attemptedEmailHash(attemptedEmailHash)
                .ipAddress(context.ipAddress())
                .userAgent(userAgent)
                .requestId(context.requestId());
    }

    private String toJson(Map<String, String> details) {
        try {
            return jsonMapper.writeValueAsString(details);
        } catch (Exception exception) {
            throw new IllegalStateException(
                    "Unable to serialize audit details",
                    exception);
        }
    }
}