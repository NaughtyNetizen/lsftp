package com.lsftp.server.exception;

import com.lsftp.common.protocol.ErrorCode;

/**
 * Business/security failure carrying an LSFTP {@link ErrorCode} (design doc §3.7).
 * The protocol layer translates it into an ERROR frame plus the mapped HTTP status.
 */
public class LsftpException extends RuntimeException {

    private final ErrorCode errorCode;

    public LsftpException(ErrorCode errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public LsftpException(ErrorCode errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    public int getCode() {
        return errorCode.code();
    }

    public int getHttpStatus() {
        return errorCode.httpStatus();
    }
}