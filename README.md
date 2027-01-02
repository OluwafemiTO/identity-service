# Identity Service

A standalone authentication service built with Spring Boot, PostgreSQL and
jorm (a custom compile-time ORM). It registers users, verifies passwords with
Argon2id, protects accounts against guessing, and records security-sensitive
events in an append-only audit log.

**Status:** Stage 1 (registration and login) is built. **Login does not issue
tokens yet.** It returns a temporary user body, and Stage 2 replaces it with an
access and refresh token response.

## Requirements

- Java 25 and Maven (use the included `./mvnw`)
- Docker (PostgreSQL for local runs, and Testcontainers for the tests)
- jorm `0.3.0-SNAPSHOT` installed in your local Maven repository

## Quick start

```bash
# 1. PostgreSQL for local runs
docker run --name identity-pg -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=identity \
  -p 5432:5432 -d postgres:16

# 2. Configuration. .env is git-ignored and is read automatically on startup.
cp .env.example .env
#    then edit .env. Generate the audit key with:  openssl rand -hex 32

# 3. Create the tables
./mvnw jorm:apply

# 4. Run
./mvnw spring-boot:run
```

The service listens on port 8080. The health endpoint is on a separate
management port: `http://localhost:8081/actuator/health`.

## Environment variables

There are no defaults. A missing or invalid value stops the service from
starting, with a message naming the variable (and never its value).

| Variable | Rules | Purpose |
|---|---|---|
| `DATABASE_URL` | required | JDBC URL, for example `jdbc:postgresql://localhost:5432/identity` |
| `DATABASE_USERNAME` | required | Database user |
| `DATABASE_PASSWORD` | required, not blank | Database password |
| `AUDIT_HASH_KEY` | required, at least 32 bytes | Secret key for the HMAC that hashes attempted emails in the audit log |

`AUDIT_HASH_KEY` is a secret. Changing it later breaks correlation between old
and new audit rows, so treat it as long-lived.

## Configuration

Set in `application.yml`. Every value has a safe default.

| Property | Default | Rules |
|---|---|---|
| `identity.password.memory-ki-b` | 19456 | at least 19456 (KiB) |
| `identity.password.iterations` | 2 | at least 2 |
| `identity.password.parallelism` | 1 | at least 1 |
| `identity.password.salt-length` | 16 | at least 16 bytes |
| `identity.password.hash-length` | 32 | at least 32 bytes |
| `identity.password.max-concurrent-hashes` | 4 | at least 1 |
| `identity.password.wait-timeout` | 2s | positive |
| `identity.lockout.threshold` | 5 | at least 1 |
| `identity.lockout.base-duration` | 1m | positive |
| `identity.lockout.max-duration` | 15m | positive, at least the base duration |
| `identity.http.max-request-body-size` | 8192 | bytes, positive |

The Argon2 minimums are deliberate. Startup refuses anything weaker than the
OWASP minimum, so production cannot be weakened by accident. Stronger values are
allowed. Each hash uses `memory-ki-b` of RAM, so peak memory for hashing is
`max-concurrent-hashes x memory`. Size the container accordingly.

Logging is plain text by default. With `SPRING_PROFILES_ACTIVE=prod` it switches to
structured JSON (`application-prod.yml`), including the request ID. The Docker setup
sets that profile.

Other settings: graceful shutdown with a 30 second phase timeout, a Hikari pool
of 10 connections, and Actuator exposing only `health`, with no details.

## Endpoints

All bodies are JSON. Only these two paths are public.

### `POST /v1/auth/register`

```json
{ "email": "ada@example.com", "password": "a long passphrase" }
```

**201** returns `{ "id": "...", "email": "ada@example.com", "createdAt": "..." }`.

| Status | Code | When |
|---|---|---|
| 400 | `VALIDATION_FAILED` | missing fields, or an invalid email |
| 400 | `WEAK_PASSWORD` | password rejected by the policy (the message names the rule) |
| 409 | `EMAIL_ALREADY_REGISTERED` | the email is already taken |
| 413 | `PAYLOAD_TOO_LARGE` | body over the limit |
| 503 | `SERVICE_BUSY` | too many hashes in progress (`Retry-After: 1`) |

### `POST /v1/auth/login`

```json
{ "email": "ada@example.com", "password": "a long passphrase" }
```

**200** returns `{ "id": "...", "email": "...", "status": "ACTIVE" }`. This body is
temporary until Stage 2 adds tokens.

| Status | Code | When |
|---|---|---|
| 401 | `INVALID_CREDENTIALS` | **every** failure: unknown or malformed email, wrong password, locked, suspended or disabled |
| 413 | `PAYLOAD_TOO_LARGE` | body over the limit |
| 503 | `SERVICE_BUSY` | too many hashes in progress |

### Errors

Every error, including the ones Spring Security and the filters produce, has one shape:

```json
{ "error": { "code": "INVALID_CREDENTIALS", "message": "Invalid email or password", "requestId": "..." } }
```

| Status | Code |
|---|---|
| 400 | `VALIDATION_FAILED`, `MALFORMED_BODY`, `WEAK_PASSWORD` |
| 401 | `UNAUTHORIZED`, `INVALID_CREDENTIALS` |
| 403 | `FORBIDDEN` |
| 404 | `NOT_FOUND` |
| 405 | `METHOD_NOT_ALLOWED` |
| 406 | `NOT_ACCEPTABLE` |
| 409 | `EMAIL_ALREADY_REGISTERED` |
| 413 | `PAYLOAD_TOO_LARGE` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 500 | `INTERNAL_SERVER_ERROR` |
| 503 | `SERVICE_BUSY` |

Validation errors list field names only, never the submitted values. A request
whose `Accept` header excludes JSON gets a 406, and the error body is still JSON.

### Request IDs

Each request gets an ID, returned in the `x-request-id` response header, in every
error body, in every log line and in every audit row. A client-supplied
`x-request-id` is reused only if it matches `^[A-Za-z0-9._-]{1,128}$`. Otherwise
a UUID is generated.

## Security behavior

**Emails** are trimmed, validated, then lowercased (root locale) before every write
and lookup. Validation happens **before** lowercasing, because some non-ASCII
characters (the Kelvin sign, for example) lowercase into ASCII. The rules are an
allowlist, not an RFC parser:
- at most 254 characters, exactly one `@`, something on both sides
- before the `@`: ASCII letters, digits and `. _ % + -`, not starting or ending with a dot
- after the `@`: ASCII letters, digits, `.` and `-`, containing at least one dot and not
  starting or ending with a dot or hyphen
- no `..` anywhere

Commas, quotes, angle brackets, spaces and non-ASCII characters are rejected, so none of
them can turn into extra recipients or header tricks when a notification service uses a
stored address later.

**Passwords**
- 12 to 128 characters, counted as code points, after Unicode NFKC normalization.
- No composition rules. A password equal to the email address, or on the bundled
  common-password list (case-insensitive), is rejected.
- **NFKC normalization is permanent.** It is applied before the policy check, before
  hashing and before verifying. Changing it later would lock existing users out.
- Passwords are never trimmed.
- Hashed with Argon2id and a random salt per password, stored as a standard
  `$argon2id$...` string. A hash made with older parameters is upgraded on the
  next successful login.

**Login failure handling.** Every failing path runs exactly one Argon2 operation
(`verify` or a dummy `burnVerify`), so response time does not reveal whether an
account exists.

| Case | Argon2 operation | Counts as a failed attempt |
|---|---|---|
| Unknown or malformed email | dummy verify | no |
| Locked account | dummy verify | no |
| Suspended or disabled account | dummy verify | no |
| Wrong password | real verify | yes |

A locked account is never checked against the real password, and attempts during
a lock do not increment the counter, so an attacker cannot extend a victim's lock
by hammering the account.

**Lockout.** At 5 consecutive failures the account locks for 1 minute. Each further
failure doubles the lock, capped at 15 minutes: 5 failures give 1m, 6 give 2m, 7 give
4m, 8 give 8m and 9 or more give 15m. The counter is not reset when a lock expires,
so the next failure escalates. A successful login resets it. The counter is
incremented atomically in the database.

**Capacity.** Hashing uses a lot of memory, so concurrent hashes are capped. Extra
requests wait briefly and then get a 503. A 503 never counts as a failed login and
never writes an audit row.

**Requests.** Bodies are limited to 8 KB (a declared length is refused before it is
read, and a streamed body is counted as it is read). The IP address in the audit log
comes from the TCP connection only, never from `X-Forwarded-For`.

**Deny by default.** Only `POST /v1/auth/register` and `POST /v1/auth/login` are public
(for any method, so a wrong method gets a 405). Every other path, including paths that
do not exist, returns 401 in the error envelope. A new endpoint is therefore closed
until someone deliberately opens it, and the 401 does not reveal which paths exist.

## Audit log

The `audit_events` table is append-only by convention, with no foreign key to
`users` so history survives a deleted user. State changes and their audit rows
commit in one transaction.

| Event | Written when |
|---|---|
| `USER_REGISTERED` | an account is created |
| `LOGIN_SUCCEEDED` | a login succeeds |
| `LOGIN_FAILED` | any login failure. `details` holds a JSON reason: `UNKNOWN_EMAIL`, `WRONG_PASSWORD`, `LOCKED` or `NOT_ACTIVE` |
| `ACCOUNT_LOCKED` | a failure pushes the account over the threshold |

Each row also stores the subject user ID, IP address, user agent (truncated to 512
characters) and request ID. For an unknown email the row stores **no user ID and no
raw input**, only an HMAC-SHA256 of the attempted email. Users often paste
passwords into the email field, and a plain hash of an email could be confirmed by
guessing candidates.

Never delete or rename an event type. Old rows would become unreadable.

## Database

Migrations are in `migrations/` and are applied by jorm, not at application
startup. Commit `migrations/` with `snapshot.json`, and never edit an applied
migration.

```bash
./mvnw compile jorm:migrate -Djorm.name=describe_the_change   # generate from entity changes
./mvnw jorm:apply                                             # apply
./mvnw jorm:status                                            # show state
```

The jorm plugin reads its connection from `pom.xml`, which holds throwaway local
values only. For any other environment, pass `-Djorm.url`, `-Djorm.user` and
`-Djorm.password`. In production, use a migration role separate from the
application's runtime role.

| Table | Purpose |
|---|---|
| `users` | id (UUID), email (unique), password hash, status, failed login count, locked until, last login, timestamps |
| `audit_events` | id (UUID), type, subject user, attempted email hash, IP, user agent, request ID, details, created at. Indexed on (subject, created) and (type, created) |

Account status is `ACTIVE`, `SUSPENDED` or `DISABLED`. Only `ACTIVE` accounts can
log in.

## Project structure

```
src/main/java/dev/femi/identity/
  IdentityServiceApplication.java
  config/     jorm client, password hasher bean, security filter chain, credential guard
  common/     error codes and envelope, exception handler, request ID and body-size filters
  user/       User entity, UserStatus, EmailNormalizer
  auth/       AuthController, registration and login services, lockout policy, DTOs
  password/   PasswordHasher (Argon2id), PasswordPolicy, HashConcurrencyLimiter, properties
  audit/      AuditEvent entity, AuditService, AuditEmailHasher
  db/         generated by jorm at compile time (JormClient), not committed
migrations/   jorm SQL migrations and snapshot
src/test/     unit and integration tests (Testcontainers PostgreSQL)
```

Rules: controllers never touch the database client. Services own transactions
(`db.transaction`, not Spring's `@Transactional`). Only DTOs cross the API boundary.
**jorm records contain every column, including `passwordHash`, and print all of them in
`toString()`. Never log or return a record.**

## Testing

```bash
./mvnw clean verify          # everything except the benchmarks
```

Tests start their own PostgreSQL container, so Docker must be running. Persistence
and integration tests apply the real migrations to an empty database.

Benchmarks are excluded from normal runs:

```bash
./mvnw -Dtest=HashBenchmark -DexcludedGroups= test      # Argon2 hash and verify time
./mvnw -Dtest=TimingBenchmark -DexcludedGroups= test    # response time by login path
```

### Requirements and their tests

| Requirement | Tests |
|---|---|
| FR-1 Registration | `RegistrationTests.validRegistrationCreatesUserAndAuditEvent` |
| FR-2 Email normalization, uniqueness, 409 | `EmailNormalizerTests`, `RegistrationTests` (`duplicateEmailReturnsConflict`, `concurrentRegistrationsAllowOnlyOneAccount`, `invalidEmailsDoNotCreateUsers`), `UserPersistenceTests.rejectsDuplicateEmail` |
| FR-3 Password policy | `PasswordPolicyTests`, `RegistrationTests.weakPasswordDoesNotCreateUser` |
| FR-4 Argon2id and rehash | `PasswordHasherTests`, `LoginTests.successfulLoginRehashesPasswordWithCurrentParameters`, `StartupValidationTests.weakArgon2ConfigurationFailsStartup` |
| FR-5 Login | `LoginTests.validLoginUpdatesLastLoginAndCreatesAuditEvent` |
| FR-6 Generic 401 | `LoginTests` (`unknownEmailAndWrongPasswordReturnIdenticalCredentialsError`, `malformedEmailReturnsGenericCredentialsError`, `lockedAndInactiveAccountsRecordCorrectAuditReasons`) |
| FR-7 One Argon2 operation per path | `LoginTests` (`unknownEmailUsesExactlyOneBurnVerify`, `malformedEmailUsesExactlyOneBurnVerify`, `wrongPasswordUsesExactlyOneVerify`, `lockedAccount...`, `inactiveAccount...`), `PasswordHasherTests.burnVerifyDoesNotThrowAndHasComparableTiming`, `TimingBenchmark` |
| FR-8 Account status | `LoginTests.inactiveAccountUsesExactlyOneBurnVerifyWithoutIncrementingCounter` |
| FR-9 Lockout | `LoginTests` (`fifthFailedLoginLocksAccount`, `failureAfterLockExpiryEscalatesLockDuration`, `successfulLoginResetsFailureCountAndClearsExpiredLock`, `thirtyConcurrentFailuresIncrementCounterAtomically`), `LockoutPolicyTests`, `LoginClockTests`, `UserPersistenceTests` (atomic increment and single-winner conditional update) |
| FR-10 Audit | `LoginTests` (audit tests), `RegistrationTests` (`validRegistrationCreatesUserAndAuditEvent`, `auditFailureRollsBackUserCreation`), `AuditEmailHasherTests`, `AuditPersistenceTests` |
| Error envelope and request IDs | `SkeletonTests`, `ResponseHeaderTests`, `AcceptHeaderTests` |
| Route security, deny by default | `AuthRouteSecurityTests` |
| NFR-1 Config validated at startup | `StartupValidationTests` (missing audit key, short audit key, weak Argon2, missing database URL) |
| NFR-2 Hash concurrency cap | `HashConcurrencyLimiterTests`, `SaturationTests` |
| NFR-3 Body limit | `BodyLimitTests`, `BodySizeLimitFilterTests` |
| NFR-4 No secrets in logs (JSON format under the `prod` profile) | `LogLeakTests`, `LoginLoggingTests`, `RegistrationTests.registrationDoesNotLogPasswordOrHash` |
| NFR-5 Graceful shutdown | verified by hand (see below). No automated test |
| NFR-6 Real PostgreSQL in tests | all persistence and integration tests |

**Shutdown check (manual).** Build and run the jar, start a slow login (raise the
Argon2 cost), send `SIGTERM` half a second later. The login must complete, new
requests must be refused, and the process must exit with code 0.

## Known gaps

These are open, and the list shrinks as they are closed.

- **Login issues no tokens.** The response body is temporary (Stage 2).
- **Registration reveals which emails exist** (409). Fixing it properly needs email
  verification, which needs a notification service.
- **No per-IP throttling and no audit retention.** Every failed login writes an audit
  row, so the table can be grown by an attacker. Planned for Stage 3 with Redis.
- **The IP address comes from the socket only.** Behind the gateway that is the
  gateway's address. Trusted-proxy handling is a gateway-integration task (Stage 6).
- **The common-password list is a small blocklist.** There is no breached-password
  check.
- **Email validation is an allowlist, not an RFC parser.** Quoted local parts,
  comments and internationalized addresses are rejected, and nothing verifies that the
  address exists.
- **The exception handler is still narrow.** Framework client errors without a dedicated
  handler would become a 500. Planned: extend `ResponseEntityExceptionHandler`.
- **Logs are plain text unless the `prod` profile is active.**
- **Graceful shutdown has no automated test.**
- **Chunked oversized bodies are unit-tested only.** The end-to-end 413 for a body
  with no declared length is not covered by an integration test.
- **jorm findings:** the annotation processor warns that `jorm.package` is not a
  recognized option, although it works.