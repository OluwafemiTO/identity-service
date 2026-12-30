
package dev.femi.identity.audit;

import static org.junit.jupiter.api.Assertions.*;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import dev.femi.identity.support.PostgresTestSupport;

import org.junit.jupiter.api.Test;

class AuditPersistenceTests extends PostgresTestSupport {

    @Test
    void createsAuditEventWithAllNullableFieldsEmpty() {
        AuditEventRecord event = DB.auditEvent().create(
                AuditEventCreateInput.builder("LOGIN_FAILED").build()
        );

        assertNotNull(event.id());
        assertEquals("LOGIN_FAILED", event.type());

        assertNull(event.subjectUserId());
        assertNull(event.attemptedEmailHash());
        assertNull(event.ipAddress());
        assertNull(event.userAgent());
        assertNull(event.requestId());
        assertNull(event.details());

        assertNotNull(event.createdAt());
    }

    @Test
    void retrievesAuditEventsNewestFirstForSubject() {
        UUID subjectId = UUID.randomUUID();
        Instant baseTime = Instant.now();

        AuditEventRecord oldest = DB.auditEvent().create(
                AuditEventCreateInput.builder("LOGIN_FAILED")
                        .subjectUserId(subjectId)
                        .createdAt(baseTime)
                        .build()
        );

        AuditEventRecord middle = DB.auditEvent().create(
                AuditEventCreateInput.builder("LOGIN_SUCCESS")
                        .subjectUserId(subjectId)
                        .createdAt(baseTime.plusSeconds(1))
                        .build()
        );

        AuditEventRecord newest = DB.auditEvent().create(
                AuditEventCreateInput.builder("LOGOUT")
                        .subjectUserId(subjectId)
                        .createdAt(baseTime.plusSeconds(2))
                        .build()
        );

        List<AuditEventRecord> events = DB.auditEvent().findMany(
                query -> query
                        .where(where -> where.subjectUserId().eq(subjectId))
                        .orderBy(order -> order.createdAt().desc())
        );

        assertEquals(
                List.of(newest.id(), middle.id(), oldest.id()),
                events.stream()
                        .map(AuditEventRecord::id)
                        .toList()
        );
    }
}
