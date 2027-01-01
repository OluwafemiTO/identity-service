package dev.femi.identity.config;

import java.time.Clock;

import javax.sql.DataSource;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import dev.femi.identity.auth.LockoutProperties;
import dev.femi.identity.common.HttpRequestProperties;
import dev.femi.identity.db.JormClient;
import dev.femi.identity.password.PasswordProperties;

@Configuration
@EnableConfigurationProperties({
        PasswordProperties.class,
        LockoutProperties.class,
        HttpRequestProperties.class
})
public class JormConfig {

    @Bean
    public JormClient jormClient(DataSource dataSource) {
        return new JormClient(dataSource);
    }

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}