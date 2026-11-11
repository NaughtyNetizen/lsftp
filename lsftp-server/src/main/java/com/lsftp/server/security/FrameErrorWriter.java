package com.lsftp.server.security;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.ErrorFrame;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Writes an LSFTP ERROR frame (7F) as JSON with the HTTP status mapped from the error code. */
public final class FrameErrorWriter {

    private FrameErrorWriter() {
    }

    public static void write(HttpServletResponse response, ErrorCode code, String message) throws IOException {
        response.setStatus(code.httpStatus());
        response.setContentType("application/json;charset=UTF-8");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setHeader(Protocol.H_VERSION, Integer.toString(Protocol.VERSION));
        response.setHeader(Protocol.H_TYPE, MessageType.ERROR.code());
        response.getWriter().write(FrameCodec.encodeToString(new ErrorFrame(code.code(), message)));
        response.getWriter().flush();
    }
}