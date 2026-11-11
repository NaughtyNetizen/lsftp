package com.lsftp.common.protocol;

public enum ErrorCode {
    BAD_REQUEST(4001, 400),
    UNAUTHORIZED(4011, 401),
    FORBIDDEN(4031, 403),
    NOT_FOUND(4041, 404),
    REPLAY(4091, 409),
    TOO_LARGE(4131, 413),
    LOCKED(4231, 423),
    RATE_LIMITED(4291, 429),
    INTERNAL(5001, 500);

    private final int code;
    private final int httpStatus;

    ErrorCode(int code, int httpStatus) {
        this.code = code;
        this.httpStatus = httpStatus;
    }

    public int code() {
        return code;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public static ErrorCode fromCode(int code) {
        for (ErrorCode e : values()) {
            if (e.code == code) {
                return e;
            }
        }
        throw new IllegalArgumentException("unknown LSFTP error code: " + code);
    }
}