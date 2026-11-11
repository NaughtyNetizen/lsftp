package com.lsftp.common.util;

import java.util.regex.Pattern;

public final class Validators {

    private static final Pattern USERNAME = Pattern.compile("^[a-zA-Z0-9_]{3,32}$");
    private static final Pattern LETTER = Pattern.compile("[a-zA-Z]");
    private static final Pattern DIGIT = Pattern.compile("[0-9]");

    private Validators() {
    }

    public static boolean isValidUsername(String username) {
        return username != null && USERNAME.matcher(username).matches();
    }

    public static boolean isValidPassword(String password) {
        return password != null
                && password.length() >= 8 && password.length() <= 128
                && LETTER.matcher(password).find()
                && DIGIT.matcher(password).find();
    }
}