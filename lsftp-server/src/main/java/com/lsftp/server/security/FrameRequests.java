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
        String uri = request.getRequestURI();
        if (uri == null) {
            return false;
        }
        String contextPath = request.getContextPath();
        String path = (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath))
                ? uri.substring(contextPath.length()) : uri;
        return Protocol.FRAME_ENDPOINT.equals(path);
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