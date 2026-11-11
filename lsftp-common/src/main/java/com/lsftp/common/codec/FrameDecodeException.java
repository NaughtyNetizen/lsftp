package com.lsftp.common.codec;

public class FrameDecodeException extends RuntimeException {

    public FrameDecodeException(String message, Throwable cause) {
        super(message, cause);
    }

    public FrameDecodeException(String message) {
        super(message);
    }
}