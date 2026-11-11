package com.lsftp.server.security;

import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import jakarta.servlet.http.HttpServletRequest;

/** Shared helpers for the LSFTP frame endpoint filters. */
final class FrameRequests {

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
        String uri = request.getRequestURI();
        if (uri == null) {
            return null;
        }
        String contextPath = request.getContextPath();
        return (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
                ? uri.substring(contextPath.length()) : uri;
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