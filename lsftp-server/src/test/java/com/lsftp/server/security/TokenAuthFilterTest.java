package com.lsftp.server.security;

import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.domain.UserAccount;
import com.lsftp.server.repo.AuditEntryRepository;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.repo.UserAccountRepository;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.AuthService;
import com.lsftp.server.service.SessionContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ActiveProfiles;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Token authentication filter: anonymous registration/login frames pass, every other frame needs
 * a valid token, failures produce a 401 JSON ErrorFrame(4011) and an AUTH_FAIL audit record.
 */
@SpringBootTest
@ActiveProfiles("test")
class TokenAuthFilterTest {

    private static final String IP = "198.51.100.20";
    private static final String PASSWORD = "Passw0rd!23";

    @Autowired
    private AuthService authService;

    @Autowired
    private UserAccountRepository userRepository;

    @Autowired
    private SessionTokenRepository sessionRepository;

    @Autowired
    private AuditEntryRepository auditRepository;

    private TokenAuthFilter filter;

    @BeforeEach
    void setUp() {
        sessionRepository.deleteAll();
        auditRepository.deleteAll();
        userRepository.deleteAll();
        SecurityContextHolder.clearContext();
        filter = new TokenAuthFilter(authService);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    private MockHttpServletRequest frameRequest(String typeCode) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", Protocol.FRAME_ENDPOINT);
        request.setRequestURI(Protocol.FRAME_ENDPOINT);
        request.setRemoteAddr(IP);
        if (typeCode != null) {
            request.addHeader(Protocol.H_TYPE, typeCode);
        }
        return request;
    }

    private String registerAndLogin(String username) {
        authService.register(new RegisterRequest(username, PASSWORD), IP);
        return authService.login(new LoginRequest(username, PASSWORD), IP).token();
    }

    @Test
    void registerAndLoginFramesDoNotRequireAToken() throws Exception {
        for (MessageType type : new MessageType[]{MessageType.REGISTER_REQUEST, MessageType.LOGIN_REQUEST}) {
            MockHttpServletRequest request = frameRequest(type.code());
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(request, response, chain);

            assertThat(chain.getRequest()).isNotNull();
            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        }
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).isEmpty();
    }

    @Test
    void missingTokenIsRejectedWith401ErrorFrame() throws Exception {
        MockHttpServletRequest request = frameRequest(MessageType.CATALOG_REQUEST.code());
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentType()).contains("application/json");
        assertThat(response.getContentAsString()).contains("4011");
        assertThat(response.getHeader(Protocol.H_TYPE)).isEqualTo(MessageType.ERROR.code());
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).hasSize(1);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void invalidTokenIsRejectedWith401() throws Exception {
        MockHttpServletRequest request = frameRequest(MessageType.CATALOG_REQUEST.code());
        request.addHeader(Protocol.H_TOKEN, "forged-token-value");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentAsString()).contains("4011");
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).hasSize(1);
    }

    @Test
    void expiredTokenIsRejectedWith401() throws Exception {
        String token = registerAndLogin("expired_user");
        SessionToken session = sessionRepository.findAll().get(0);
        session.setExpiresAt(Instant.now().minus(1, ChronoUnit.MINUTES));
        sessionRepository.saveAndFlush(session);

        MockHttpServletRequest request = frameRequest(MessageType.HEARTBEAT_REQUEST.code());
        request.addHeader(Protocol.H_TOKEN, token);
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).hasSize(1);
    }

    @Test
    void validTokenPopulatesSecurityContextAndSessionAttribute() throws Exception {
        String token = registerAndLogin("valid_user");
        MockHttpServletRequest request = frameRequest(MessageType.UPLOAD_INIT.code());
        request.addHeader(Protocol.H_TOKEN, token);
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(response.getStatus()).isEqualTo(200);
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertThat(authentication).isNotNull();
        assertThat(authentication.isAuthenticated()).isTrue();
        assertThat(authentication.getName()).isEqualTo("valid_user");
        assertThat(authentication.getAuthorities())
                .extracting(Object::toString).containsExactly("ROLE_USER");
        Object attribute = request.getAttribute(TokenAuthFilter.SESSION_ATTRIBUTE);
        assertThat(attribute).isInstanceOf(SessionContext.class);
        assertThat(((SessionContext) attribute).user().getUsername()).isEqualTo("valid_user");
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).isEmpty();
    }

    @Test
    void adminRoleIsMappedToRoleAdminAuthority() throws Exception {
        String token = registerAndLogin("root_user");
        UserAccount user = userRepository.findByUsername("root_user").orElseThrow();
        user.setRole(Role.ADMIN);
        userRepository.saveAndFlush(user);

        MockHttpServletRequest request = frameRequest(MessageType.CATALOG_REQUEST.code());
        request.addHeader(Protocol.H_TOKEN, token);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting(Object::toString).containsExactly("ROLE_ADMIN");
    }

    @Test
    void vipRoleIsMappedToRoleVipAuthority() throws Exception {
        String token = registerAndLogin("vip_user");
        UserAccount user = userRepository.findByUsername("vip_user").orElseThrow();
        user.setRole(Role.VIP);
        userRepository.saveAndFlush(user);

        MockHttpServletRequest request = frameRequest(MessageType.CATALOG_REQUEST.code());
        request.addHeader(Protocol.H_TOKEN, token);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(SecurityContextHolder.getContext().getAuthentication().getAuthorities())
                .extracting(Object::toString).containsExactly("ROLE_VIP");
    }

    @Test
    void revokedTokenIsRejectedWith401() throws Exception {
        String token = registerAndLogin("revoked_user");
        authService.logout(token, IP);
        auditRepository.deleteAll();

        MockHttpServletRequest request = frameRequest(MessageType.DELETE_REQUEST.code());
        request.addHeader(Protocol.H_TOKEN, token);
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentAsString().getBytes(StandardCharsets.UTF_8)).isNotEmpty();
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).hasSize(1);
    }

    @Test
    void requestsOutsideTheFrameEndpointAreNotFiltered() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/index.html");
        request.setRequestURI("/index.html");
        MockFilterChain chain = new MockFilterChain();

        assertThat(filter.shouldNotFilter(request)).isTrue();
        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(auditRepository.findAll()).isEmpty();
    }

    @Test
    void frameEndpointIsFiltered() {
        assertThat(filter.shouldNotFilter(frameRequest(MessageType.CATALOG_REQUEST.code()))).isFalse();
    }
}