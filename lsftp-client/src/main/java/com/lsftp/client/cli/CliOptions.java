package com.lsftp.client.cli;

import java.nio.file.Path;
import java.util.Map;

/**
 * CLI 启动配置：命令行参数优先，其次环境变量，最后默认值。
 *
 * <p>支持 {@code --key value} 与 {@code --key=value} 两种写法；环境变量：
 * LSFTP_SERVER / LSFTP_KEYSTORE / LSFTP_KEYSTORE_PASSWORD / LSFTP_TRUSTSTORE / LSFTP_TRUSTSTORE_PASSWORD。</p>
 */
public record CliOptions(String server, Path keystore, String keystorePassword,
                         Path truststore, String truststorePassword) {

    public static final String DEFAULT_SERVER = "https://localhost:8443";

    public static CliOptions parse(String[] args, Map<String, String> env) {
        String server = value(env, "LSFTP_SERVER", DEFAULT_SERVER);
        String keystore = env.get("LSFTP_KEYSTORE");
        String keystorePassword = env.get("LSFTP_KEYSTORE_PASSWORD");
        String truststore = env.get("LSFTP_TRUSTSTORE");
        String truststorePassword = env.get("LSFTP_TRUSTSTORE_PASSWORD");

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (!arg.startsWith("--")) {
                throw new IllegalArgumentException("unexpected argument: " + arg);
            }
            String name;
            String val;
            int eq = arg.indexOf('=');
            if (eq >= 0) {
                name = arg.substring(2, eq);
                val = arg.substring(eq + 1);
            } else {
                name = arg.substring(2);
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("missing value for --" + name);
                }
                val = args[++i];
            }
            switch (name) {
                case "server" -> server = val;
                case "keystore" -> keystore = val;
                case "keystore-password" -> keystorePassword = val;
                case "truststore" -> truststore = val;
                case "truststore-password" -> truststorePassword = val;
                default -> throw new IllegalArgumentException("unknown option: --" + name);
            }
        }
        while (server.endsWith("/")) {
            server = server.substring(0, server.length() - 1);
        }
        if (server.isBlank()) {
            throw new IllegalArgumentException("--server must not be empty");
        }
        return new CliOptions(server,
                keystore == null ? null : Path.of(keystore), keystorePassword,
                truststore == null ? null : Path.of(truststore), truststorePassword);
    }

    public boolean isTls() {
        return server.toLowerCase().startsWith("https:");
    }

    private static String value(Map<String, String> env, String key, String fallback) {
        String v = env.get(key);
        return v == null || v.isBlank() ? fallback : v;
    }
}