package dev.femi.identity.support;

import java.nio.file.Path;

import javax.sql.DataSource;

import dev.femi.identity.db.JormClient;
import dev.jorm.schema.Migrator;

import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.postgresql.PostgreSQLContainer; 

public abstract class PostgresTestSupport {

    @SuppressWarnings("resource")
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17");

    protected static final DataSource DATA_SOURCE;
    protected static final JormClient DB;

    static {
        POSTGRES.start();

        PGSimpleDataSource ds = new PGSimpleDataSource();
        ds.setUrl(POSTGRES.getJdbcUrl());
        ds.setUser(POSTGRES.getUsername());
        ds.setPassword(POSTGRES.getPassword());

        try {
            new Migrator(ds).apply(Path.of("migrations"));
        } catch (Exception e) {
            POSTGRES.stop();
            throw new ExceptionInInitializerError(e);
        }

        DATA_SOURCE = ds;
        DB = new JormClient(ds);
    }
}