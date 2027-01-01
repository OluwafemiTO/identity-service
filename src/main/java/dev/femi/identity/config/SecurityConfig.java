
package dev.femi.identity.config;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.slf4j.MDC;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;

import tools.jackson.databind.ObjectMapper;

import dev.femi.identity.common.ApiError;
import dev.femi.identity.common.ErrorCode;
import dev.femi.identity.common.RequestIdContext;
import jakarta.servlet.http.HttpServletResponse;

@Configuration
public class SecurityConfig {

        @Bean
        public SecurityFilterChain securityFilterChain(
                        HttpSecurity http,
                        ObjectMapper objectMapper) throws Exception {

                AuthenticationEntryPoint authenticationEntryPoint = (request, response, exception) -> writeError(
                                response,
                                objectMapper, ErrorCode.UNAUTHORIZED);

                AccessDeniedHandler accessDeniedHandler = (request, response, exception) -> writeError(response,
                                objectMapper,
                                ErrorCode.FORBIDDEN);

                http
                                .csrf(AbstractHttpConfigurer::disable)

                                .sessionManagement(session -> session.sessionCreationPolicy(
                                                SessionCreationPolicy.STATELESS))

                                .formLogin(AbstractHttpConfigurer::disable)
                                .httpBasic(AbstractHttpConfigurer::disable)
                                .logout(AbstractHttpConfigurer::disable)
                                .requestCache(AbstractHttpConfigurer::disable)

                                .exceptionHandling(exceptions -> exceptions
                                                .authenticationEntryPoint(authenticationEntryPoint)
                                                .accessDeniedHandler(accessDeniedHandler))

                                .authorizeHttpRequests(auth -> auth
                                                .requestMatchers(
                                                                "/v1/auth/register",
                                                                "/v1/auth/login")
                                                .permitAll()
                                                .requestMatchers(
                                                                "/v1/auth/**",
                                                                "/v1/private/**")
                                                .authenticated()
                                                .requestMatchers("/actuator/health").permitAll()
                                                .anyRequest().permitAll());

                return http.build();
        }

        private void writeError(
                        HttpServletResponse response,
                        ObjectMapper objectMapper,
                        ErrorCode errorCode) throws IOException {

                String requestId = MDC.get(RequestIdContext.MDC_KEY);

                ApiError apiError = ApiError.of(
                                errorCode,
                                requestId != null ? requestId : "unknown");

                response.setStatus(errorCode.getStatus().value());
                response.setContentType(MediaType.APPLICATION_JSON_VALUE);
                response.setCharacterEncoding(StandardCharsets.UTF_8.name());

                objectMapper.writeValue(response.getOutputStream(), apiError);
        }
}
