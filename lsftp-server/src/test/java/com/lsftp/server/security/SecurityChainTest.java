package com.lsftp.server.security;

import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end filter chain behaviour: STATELESS + CSRF exemption for the custom-header protocol,
 * public frame endpoint authenticated by TokenAuthFilter, ADMIN-only administration paths and
 * the RateLimitFilter -> TokenAuthFilter -> business ordering.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityChainTest {

    @Autowired
    private MockMvc mockMvc;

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
                        .header(Protocol.H_TYPE, MessageType.LOGIN_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nobody\",\"password\":\"Passw0rd!23\"}"))
                // no controller yet: reaching 404 proves security + filters let the frame through
                .andExpect(status().isNotFound());
    }

    @Test
    void registerFrameIsPublicAndCsrfExempt() throws Exception {
        mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                        .with(fromIp("10.2.0.2"))
                        .header(Protocol.H_TYPE, MessageType.REGISTER_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nobody\",\"password\":\"Passw0rd!23\"}"))
                .andExpect(status().isNotFound());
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
                            .header(Protocol.H_TYPE, MessageType.LOGIN_REQUEST.code())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"nobody\",\"password\":\"Passw0rd!23\"}"))
                    .andExpect(status().isNotFound());
        }

        mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                        .with(fromIp("10.2.0.4"))
                        .header(Protocol.H_TYPE, MessageType.LOGIN_REQUEST.code())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nobody\",\"password\":\"Passw0rd!23\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.code").value(4291));
    }

    @Test
    void adminPathsRequireAdminRole() throws Exception {
        mockMvc.perform(get("/admin/audit").with(fromIp("10.2.0.5")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(4011));

        mockMvc.perform(get("/admin/audit").with(fromIp("10.2.0.5")).with(user("plain").roles("USER")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value(4031));

        mockMvc.perform(get("/admin/audit").with(fromIp("10.2.0.5")).with(user("root").roles("ADMIN")))
                .andExpect(status().isNotFound());
    }

    @Test
    void publicUiPathsAreReachableWithoutAuthentication() throws Exception {
        mockMvc.perform(get("/").with(fromIp("10.2.0.6")))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/login").with(fromIp("10.2.0.6")))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/register").with(fromIp("10.2.0.6")))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/css/app.css").with(fromIp("10.2.0.6")))
                .andExpect(status().isNotFound());
    }

    @Test
    void unknownPathsAreDeniedByDefault() throws Exception {
        mockMvc.perform(get("/internal/metrics").with(fromIp("10.2.0.7")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(4011));
    }
}