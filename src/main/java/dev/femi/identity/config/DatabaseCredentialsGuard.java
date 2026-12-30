package dev.femi.identity.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

@Component
public class DatabaseCredentialsGuard {

    public DatabaseCredentialsGuard(
            @Value("${DATABASE_PASSWORD}") String password) {

        Assert.hasText(
                password,
                "DATABASE_PASSWORD must be configured");
    }
}
