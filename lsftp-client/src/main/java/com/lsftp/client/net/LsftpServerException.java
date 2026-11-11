package com.lsftp.client.net;

import java.io.IOException;

/**
 * 服务端 ERROR("7F") 帧的异常表示：携带 LSFTP 错误码与消息。
 * CLI 只打印 code + message，不打印堆栈。
 */
public class LsftpServerException extends IOException {

    private static final long serialVersionUID = 1L;

    private final int code;

    public LsftpServerException(int code, String message) {
        super(message);
        this.code = code;
    }

    public int code() {
        return code;
    }

    @Override
    public String toString() {
        return "LSFTP error " + code + ": " + getMessage();
    }
}