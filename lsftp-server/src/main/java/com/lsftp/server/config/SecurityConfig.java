package com.lsftp.server.config;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.security.FrameErrorWriter;
import com.lsftp.server.security.RateLimitFilter;
import com.lsftp.server.security.RateLimiter;
import com.lsftp.server.security.TokenAuthFilter;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.AuthService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Security configuration (design doc §4).
 *
 * <ul>
 *   <li>BCrypt strength 12 for password hashing;</li>
 *   <li>STATELESS sessions and CSRF disabled: the protocol authenticates with a custom
 *       {@code LSFTP-Token} header, which browsers never attach automatically, so CSRF does not
 *       apply (design doc §7.4);</li>
 *   <li>{@code /lsftp/v1/frame} is permitted at the HTTP layer and authenticated by
 *       {@link TokenAuthFilter}; static UI shells and the login/register pages are public;</li>
 *   <li>{@code /admin/**} requires ROLE_ADMIN, everything else is denied by default;</li>
 *   <li>filter order: RateLimitFilter -> TokenAuthFilter -> business;</li>
 *   <li>authentication/authorization failures are answered with JSON ErrorFrames.</li>
 * </ul>
 */
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    public static final int BCRYPT_STRENGTH = 12;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(BCRYPT_STRENGTH);
    }

    @Bean
    public RateLimiter rateLimiter(ServerProperties properties) {
        return new RateLimiter(properties);
    }

    @Bean
    public SecurityFilterChain lsftpSecurityFilterChain(HttpSecurity http,
                                                        RateLimiter rateLimiter,
                                                        AuthService authService,
                                                        SessionTokenRepository sessionRepository,
                                                        AuditService auditService) throws Exception {
        // constructed here (not as beans) so Spring Boot does not also register them as plain
        // servlet filters: they must run inside the security chain, in this exact order
        RateLimitFilter rateLimitFilter = new RateLimitFilter(rateLimiter, sessionRepository, auditService);
        TokenAuthFilter tokenAuthFilter = new TokenAuthFilter(authService);

        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(registry -> registry
                        .requestMatchers(Protocol.FRAME_ENDPOINT).permitAll()
                        // UI page shells are public; all data flows through the frame endpoint
                        // or /admin/api/** with the LSFTP-Token header (design doc §7.4)
                        .requestMatchers("/", "/login", "/register", "/tasks", "/admin/audit",
                                "/error", "/favicon.ico",
                                "/css/**", "/js/**", "/images/**", "/static/**", "/webjars/**").permitAll()
                        .requestMatchers("/admin/api/**").hasRole("ADMIN")
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .exceptionHandling(handling -> handling
                        .authenticationEntryPoint((request, response, exception) ->
                                FrameErrorWriter.write(response, ErrorCode.UNAUTHORIZED, "authentication required"))
                        .accessDeniedHandler((request, response, exception) ->
                                FrameErrorWriter.write(response, ErrorCode.FORBIDDEN, "access denied")))
                .addFilterBefore(rateLimitFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(tokenAuthFilter, RateLimitFilter.class);

        return http.build();
    }
}