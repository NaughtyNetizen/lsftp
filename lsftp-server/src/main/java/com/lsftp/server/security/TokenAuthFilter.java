package com.lsftp.server.security;

import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.service.AuthService;
import com.lsftp.server.service.SessionContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Token authentication for the LSFTP frame endpoint and the ADMIN audit API
 * (design doc §3.6, §7.4).
 *
 * <p>Runs after {@link RateLimitFilter}. REGISTER/LOGIN frames pass through anonymously; every
 * other frame must carry {@code LSFTP-Token}. A valid token populates the Spring security context
 * with {@code ROLE_<role>} authorities and exposes the {@link SessionContext} as the request
 * attribute {@value #SESSION_ATTRIBUTE} for the protocol layer (ownership checks, sequence
 * numbers). Failures answer 401 + ErrorFrame(4011); AuthService writes the AUTH_FAIL audit.</p>
 */
public class TokenAuthFilter extends OncePerRequestFilter {

    public static final String SESSION_ATTRIBUTE = "lsftp.session";

    private final AuthService authService;

    public TokenAuthFilter(AuthService authService) {
        this.authService = authService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // frame endpoint + ADMIN audit API (same LSFTP-Token session system, design doc §7.4)
        return !FrameRequests.isFrameEndpoint(request) && !FrameRequests.isAdminApiEndpoint(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String type = request.getHeader(Protocol.H_TYPE);
        if (FrameRequests.isAnonymousFrame(type)) {
            chain.doFilter(request, response);
            return;
        }

        String token = request.getHeader(Protocol.H_TOKEN);
        SessionContext context;
        try {
            context = authService.authenticate(token, request.getRemoteAddr());
        } catch (LsftpException e) {
            SecurityContextHolder.clearContext();
            FrameErrorWriter.write(response, e.getErrorCode(), e.getMessage());
            return;
        }

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                context.user().getUsername(), null,
                List.of(new SimpleGrantedAuthority("ROLE_" + context.user().getRole().name())));
        authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authentication);
        request.setAttribute(SESSION_ATTRIBUTE, context);

        chain.doFilter(request, response);
    }
}