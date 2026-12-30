
package dev.femi.identity.user;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import dev.femi.identity.support.PostgresTestSupport;
import dev.jorm.runtime.JormException;

import org.junit.jupiter.api.Test;

class UserPersistenceTests extends PostgresTestSupport {

    private UserRecord createUser() {
        String email = System.nanoTime() + "@example.com";

        return DB.user().create(
                UserCreateInput.builder(email, "test-password-hash").build()
        );
    }

    @Test
    void createsUserWithDatabaseDefaults() {
        UserRecord user = createUser();

        assertNotNull(user.id());
        assertInstanceOf(UUID.class, user.id());
        assertEquals(UserStatus.ACTIVE, user.status());
        assertEquals(0, user.failedLoginCount());
        assertNotNull(user.createdAt());
        assertNotNull(user.updatedAt());
    }

    @Test
    void rejectsDuplicateEmail() {
        String email = System.nanoTime() + "@example.com";

        DB.user().create(
                UserCreateInput.builder(email, "password-hash").build()
        );

        JormException exception = assertThrows(
                JormException.class,
                () -> DB.user().create(
                        UserCreateInput.builder(email, "another-hash").build()
                )
        );

        SQLException sqlException = assertInstanceOf(
                SQLException.class,
                exception.getCause()
        );

        assertEquals("23505", sqlException.getSQLState());
    }

    @Test
    void incrementsFailedLoginCountAtomicallyAcrossThreads() throws Exception {
        UserRecord user = createUser();

        int threadCount = 50;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < threadCount; i++) {
                futures.add(executor.submit(() -> {
                    start.await();

                    DB.user().update(
                            user.id(),
                            update -> update.incrementFailedLoginCount(1)
                    );

                    return null;
                }));
            }

            start.countDown();

            for (Future<?> future : futures) {
                future.get();
            }
        } finally {
            executor.shutdownNow();
        }

        UserRecord updated = DB.user()
                .findById(user.id())
                .orElseThrow();

        assertEquals(50, updated.failedLoginCount());
    }

    @Test
    void conditionalUpdateChangesRowOnlyOnceAcrossThreads() throws Exception {
        UserRecord user = createUser();

        int threadCount = 32;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < threadCount; i++) {
                futures.add(executor.submit(() -> {
                    start.await();

                    return DB.user().updateMany(
                            where -> where
                                    .id().eq(user.id())
                                    .status().eq(UserStatus.ACTIVE),
                            update -> update.status(UserStatus.SUSPENDED)
                    );
                }));
            }

            start.countDown();

            int successfulUpdates = 0;

            for (Future<Integer> future : futures) {
                successfulUpdates += future.get();
            }

            assertEquals(1, successfulUpdates);
        } finally {
            executor.shutdownNow();
        }

        UserRecord updated = DB.user()
                .findById(user.id())
                .orElseThrow();

        assertEquals(UserStatus.SUSPENDED, updated.status());
    }

    @Test
    void updateRefreshesUpdatedAt() throws InterruptedException {
        UserRecord user = createUser();
        Instant originalUpdatedAt = user.updatedAt();

        Thread.sleep(10);

        UserRecord updated = DB.user().update(
                user.id(),
                change -> change.email(UUID.randomUUID() + "@example.com")
        );

        assertTrue(updated.updatedAt().isAfter(originalUpdatedAt));
    }
}
