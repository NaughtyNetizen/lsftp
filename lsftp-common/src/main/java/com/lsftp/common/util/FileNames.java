package com.lsftp.common.util;

import com.lsftp.common.protocol.Protocol;

import java.util.Set;

public final class FileNames {

    private static final Set<String> RESERVED = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9");

    private FileNames() {
    }

    public static boolean isValid(String name) {
        if (name == null || name.isBlank() || name.length() > Protocol.MAX_FILENAME_LENGTH) {
            return false;
        }
        if (name.equals(".") || name.equals("..")
                || name.contains("..") || name.contains("/") || name.contains("\\")) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F || ":*?\"<>|".indexOf(c) >= 0) {
                return false;
            }
        }
        String base = name.split("\\.", 2)[0].toUpperCase();
        return !RESERVED.contains(base);
    }
}