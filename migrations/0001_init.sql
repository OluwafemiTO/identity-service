CREATE TABLE "audit_events" (
  "id" uuid NOT NULL DEFAULT gen_random_uuid(),
  "type" varchar(64) NOT NULL,
  "subject_user_id" uuid,
  "attempted_email_hash" varchar(64),
  "ip_address" varchar(45),
  "user_agent" varchar(512),
  "request_id" varchar(128),
  "details" text,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_audit_events" PRIMARY KEY ("id")
);

CREATE TABLE "users" (
  "id" uuid NOT NULL DEFAULT gen_random_uuid(),
  "email" varchar(254) NOT NULL,
  "password_hash" varchar(255) NOT NULL,
  "status" varchar(255) NOT NULL DEFAULT 'ACTIVE',
  "failed_login_count" integer NOT NULL DEFAULT 0,
  "locked_until" timestamptz,
  "last_login_at" timestamptz,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "uq_users_email" UNIQUE ("email"),
  CONSTRAINT "pk_users" PRIMARY KEY ("id")
);

CREATE INDEX "ix_audit_events_subject_created" ON "audit_events" ("subject_user_id", "created_at");

CREATE INDEX "ix_audit_events_type_created" ON "audit_events" ("type", "created_at");
