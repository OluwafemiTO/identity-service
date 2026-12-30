package dev.femi.identity.user;

import java.time.Instant;
import java.util.UUID;

import dev.jorm.annotations.Column;
import dev.jorm.annotations.Default;
import dev.jorm.annotations.Entity;
import dev.jorm.annotations.Id;
import dev.jorm.annotations.Nullable;
import dev.jorm.annotations.Table;
import dev.jorm.annotations.Unique;
import dev.jorm.annotations.UpdatedAt;

/**
 * User
 */
@Entity
@Table(name = "users")
public class User {
    @Id
    @Default("gen_random_uuid()")
    UUID id;

    @Unique
    @Column(length = 254)
    String email;

    @Column(length = 255)
    String passwordHash;

    @Default("'ACTIVE'")
    UserStatus status;

    @Default("0")
    Integer failedLoginCount;

    @Nullable
    Instant lockedUntil;

    @Nullable
    Instant lastLoginAt;

    @Default("now()")
    Instant createdAt;

    @UpdatedAt
    Instant updatedAt;

}