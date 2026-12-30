package dev.femi.identity.audit;

import java.time.Instant;
import java.util.UUID;

import dev.jorm.annotations.Column;
import dev.jorm.annotations.Default;
import dev.jorm.annotations.Entity;
import dev.jorm.annotations.Id;
import dev.jorm.annotations.Index;
import dev.jorm.annotations.Nullable;
import dev.jorm.annotations.Table;
import dev.jorm.annotations.Text;

/**
 * AuditEvent
 */
@Entity
@Table(name = "audit_events", indexes = {
     @Index(name = "ix_audit_events_subject_created", fields = {"subjectUserId", "createdAt"}),

    @Index(name = "ix_audit_events_type_created", fields = {"type", "createdAt"})
})
public class AuditEvent {
    @Id
    @Default("gen_random_uuid()")
    UUID id;

    @Column(length = 64)
    String type;

    @Nullable
    UUID subjectUserId;

    @Nullable
    @Column(length = 64)
    String attemptedEmailHash;

    @Nullable
    @Column(length = 45)
    String ipAddress;

    @Nullable
    @Column(length = 512)
    String userAgent;

    @Nullable
    @Column(length = 128)
    String requestId;

    @Nullable
    @Text
    String details;

    @Default("now()")
    Instant createdAt;

   

    
}