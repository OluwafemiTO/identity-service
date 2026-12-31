
package dev.femi.identity.support;

import java.nio.file.Path;

import javax.sql.DataSource;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;

import dev.femi.identity.TestcontainersConfiguration;
import dev.jorm.schema.Migrator;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
public abstract class IntegrationTestSupport {

    private static boolean migrationsApplied;

    @Autowired
    protected MockMvc mockMvc;

    @Autowired
    protected ObjectMapper objectMapper;

    @Autowired
    private DataSource dataSource;

    @BeforeEach
    void applyMigrationsOnce() throws Exception {
        synchronized (IntegrationTestSupport.class) {
            if (!migrationsApplied) {
                new Migrator(dataSource).apply(Path.of("migrations"));
                migrationsApplied = true;
            }
        }
    }
}
