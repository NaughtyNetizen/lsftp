package com.lsftp.server.security;

import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.util.UrlPathHelper;

/** Shared helpers for the LSFTP frame endpoint filters. */
final class FrameRequests {

    /**
     * Must normalize exactly like Spring MVC routing (URL-decode, strip ";..." path parameters,
     * remove the context path): a raw getRequestURI() comparison lets /lsftp/v1/frame;x or
     * /lsftp/v1/%66rame slip past the filters while MVC still dispatches them to the endpoint.
     */
    private static final UrlPathHelper PATH_HELPER = new UrlPathHelper();

    private FrameRequests() {
    }

    /** True when the request targets the single LSFTP protocol endpoint. */
    static boolean isFrameEndpoint(HttpServletRequest request) {
        return Protocol.FRAME_ENDPOINT.equals(pathOf(request));
    }

    /**
     * True for the ADMIN audit API: it authenticates with the same {@code LSFTP-Token} header
     * as the frame endpoint (Web UI shares one session system, design doc §7.4 / §12).
     */
    static boolean isAdminApiEndpoint(HttpServletRequest request) {
        String path = pathOf(request);
        return path != null && path.startsWith("/admin/api/");
    }

    private static String pathOf(HttpServletRequest request) {
        return PATH_HELPER.getPathWithinApplication(request);
    }

    /**
     * Registration and login frames are anonymous: they carry no session token, so they skip
     * token authentication (their abuse is handled by the LOGIN_IP rate limit bucket).
     */
    static boolean isAnonymousFrame(String typeCode) {
        return MessageType.REGISTER_REQUEST.code().equalsIgnoreCase(typeCode)
                || MessageType.LOGIN_REQUEST.code().equalsIgnoreCase(typeCode);
    }
}