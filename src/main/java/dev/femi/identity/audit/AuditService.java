
package dev.femi.identity.audit;

import java.util.UUID;

import org.springframework.stereotype.Service;

import dev.femi.identity.db.JormClient;

@Service
public class AuditService {

    public void record(
            JormClient tx,
            UUID userId,
            dev.femi.identity.auth.RequestContext context) {
        AuditEventCreateInput input = AuditEventCreateInput
                .builder("USER_REGISTERED")
                .subjectUserId(userId)
                .ipAddress(context.ipAddress())
                .userAgent(context.userAgent())
                .requestId(context.requestId())
                .build();

        tx.auditEvent().create(input);
    }
}
