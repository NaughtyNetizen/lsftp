package com.lsftp.server.security;

import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.UserAccount;
import com.lsftp.server.repo.UserAccountRepository;
import com.lsftp.server.service.AuthService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end filter chain behaviour: STATELESS + CSRF exemption for the custom-header protocol,
 * public frame endpoint authenticated by TokenAuthFilter, ADMIN-only administration data and
 * the RateLimitFilter -> TokenAuthFilter -> business ordering.
 *
 * <p>Updated when the frame endpoint / UI controllers landed: anonymous frames now reach real
 * business logic (401 for unknown credentials, 200 for a successful registration) instead of
 * the previous "no controller yet" 404.</p>
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityChainTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuthService authService;

    @Autowired
    private UserAccountRepository userRepository;

    private static RequestPostProcessor fromIp(String ip) {
        return request -> {
            request.setRemoteAddr(ip);
            return request;
        };
    }

    @Test
    void loginFrameIsPublicAndCsrfExempt() throws Exception {
        mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                        .with(fromIp("10.2.0.1"))
                        .header(Protocol.H_VERSION, "1")
                        .header(Protocol.H_TIMESTAMP, Long.toString(System.currentTimeMillis()))
                        .header(Protocol.H_TYPE, MessageType.LOGIN_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ghost_chain_user\",\"password\":\"Passw0rd!23\"}"))
                // unknown credentials: reaching the 401 ErrorFrame proves security + filters
                // let the anonymous frame through to the business layer
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(4011));
    }

    @Test
    void registerFrameIsPublicAndCsrfExempt() throws Exception {
        mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                        .with(fromIp("10.2.0.2"))
                        .header(Protocol.H_VERSION, "1")
                        .header(Protocol.H_TIMESTAMP, Long.toString(System.currentTimeMillis()))
                        .header(Protocol.H_TYPE, MessageType.REGISTER_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"chain_newbie\",\"password\":\"Passw0rd!23\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("chain_newbie"));
    }

    @Test
    void authenticatedFrameWithoutTokenReturns401ErrorFrame() throws Exception {
        mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                        .with(fromIp("10.2.0.3"))
                        .header(Protocol.H_TYPE, MessageType.CATALOG_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(4011));
    }

    @Test
    void rateLimitRunsBeforeTokenAuthentication() throws Exception {
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                            .with(fromIp("10.2.0.4"))
                            .header(Protocol.H_VERSION, "1")
                            .header(Protocol.H_TIMESTAMP, Long.toString(System.currentTimeMillis()))
                            .header(Protocol.H_TYPE, MessageType.LOGIN_REQUEST.code())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"ghost_chain_user\",\"password\":\"Passw0rd!23\"}"))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                        .with(fromIp("10.2.0.4"))
                        .header(Protocol.H_VERSION, "1")
                        .header(Protocol.H_TIMESTAMP, Long.toString(System.currentTimeMillis()))
                        .header(Protocol.H_TYPE, MessageType.LOGIN_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ghost_chain_user\",\"password\":\"Passw0rd!23\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value(4291));
    }

    @Test
    void adminAuditPageShellIsPublicButAdminApiRequiresAdminRole() throws Exception {
        // page shell: public (data is fetched separately with the token header)
        mockMvc.perform(get("/admin/audit").with(fromIp("10.2.0.5")))
                .andExpect(status().isOk());

        // data API: anonymous -> 401
        mockMvc.perform(get("/admin/api/audit").with(fromIp("10.2.0.5")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(4011));

        authService.register(new RegisterRequest("chain_plain", "Passw0rd!23"), "10.2.0.5");
        String plainToken = authService.login(new LoginRequest("chain_plain", "Passw0rd!23"), "10.2.0.5").token();
        mockMvc.perform(get("/admin/api/audit").with(fromIp("10.2.0.5"))
                        .header(Protocol.H_TOKEN, plainToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value(4031));

        authService.register(new RegisterRequest("chain_root", "Passw0rd!23"), "10.2.0.5");
        UserAccount root = userRepository.findByUsername("chain_root").orElseThrow();
        root.setRole(Role.ADMIN);
        userRepository.saveAndFlush(root);
        String adminToken = authService.login(new LoginRequest("chain_root", "Passw0rd!23"), "10.2.0.5").token();
        mockMvc.perform(get("/admin/api/audit").with(fromIp("10.2.0.5"))
                        .header(Protocol.H_TOKEN, adminToken))
                .andExpect(status().isOk());
    }

    @Test
    void publicUiPathsAreReachableWithoutAuthentication() throws Exception {
        mockMvc.perform(get("/").with(fromIp("10.2.0.6")))
                .andExpect(status().isOk());
        mockMvc.perform(get("/login").with(fromIp("10.2.0.6")))
                .andExpect(status().isOk());
        // no dedicated /register page: the register form lives on /login
        mockMvc.perform(get("/register").with(fromIp("10.2.0.6")))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/css/app.css").with(fromIp("10.2.0.6")))
                .andExpect(status().isOk());
    }

    @Test
    void unknownPathsAreDeniedByDefault() throws Exception {
        mockMvc.perform(get("/internal/metrics").with(fromIp("10.2.0.7")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(4011));
    }
}