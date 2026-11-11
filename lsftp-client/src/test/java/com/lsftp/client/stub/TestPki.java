package com.lsftp.client.stub;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * 测试用 PKI：调用 JDK 自带 keytool 生成 CA、服务端证书（SAN=localhost/127.0.0.1）、客户端证书，
 * 以及一个「不含本 CA」的无关 keystore（用于验证客户端不会 trust-all）。
 * 仅用于单元测试的证书校验路径，不是攻击工具。
 */
public final class TestPki {

    public static final String PASSWORD = "testpass";

    public final Path caKeystore;
    public final Path serverKeystore;
    public final Path clientKeystore;
    public final Path truststore;
    public final Path unrelatedKeystore;

    public TestPki(Path dir) throws IOException, InterruptedException {
        Files.createDirectories(dir);
        caKeystore = dir.resolve("ca.p12");
        serverKeystore = dir.resolve("server.p12");
        clientKeystore = dir.resolve("client-a.p12");
        truststore = dir.resolve("truststore.p12");
        unrelatedKeystore = dir.resolve("unrelated.p12");
        Path caCert = dir.resolve("ca.crt");

        // CA
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
                "-dname", "CN=LSFTP Test CA, OU=Test, O=LSFTP", "-ext", "bc:c",
                "-keystore", caKeystore.toString());
        keytool("-exportcert", "-alias", "ca", "-keystore", caKeystore.toString(),
                "-file", caCert.toString(), "-rfc");
        keytool("-importcert", "-alias", "ca", "-keystore", truststore.toString(),
                "-file", caCert.toString(), "-noprompt");

        // server（SAN 必须覆盖 127.0.0.1，否则主机名校验失败）
        issue(dir, serverKeystore, "server", "CN=localhost", "SAN=dns:localhost,ip:127.0.0.1", caCert);
        // client-a
        issue(dir, clientKeystore, "client", "CN=client-a", null, caCert);

        // 无关自签证书：作为 truststore 时不含本 CA，握手必须失败
        keytool("-genkeypair", "-alias", "other", "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
                "-dname", "CN=Unrelated", "-keystore", unrelatedKeystore.toString());
    }

    private void issue(Path dir, Path keystore, String alias, String dname, String ext, Path caCert)
            throws IOException, InterruptedException {
        List<String> gen = new ArrayList<>(List.of("-genkeypair", "-alias", alias, "-keyalg", "RSA",
                "-keysize", "2048", "-validity", "365", "-dname", dname, "-keystore", keystore.toString()));
        if (ext != null) {
            gen.add("-ext");
            gen.add(ext);
        }
        keytool(gen.toArray(String[]::new));

        Path csr = dir.resolve(alias + ".csr");
        Path crt = dir.resolve(alias + ".crt");
        keytool("-certreq", "-alias", alias, "-keystore", keystore.toString(), "-file", csr.toString());
        List<String> sign = new ArrayList<>(List.of("-gencert", "-alias", "ca", "-keystore", caKeystore.toString(),
                "-infile", csr.toString(), "-outfile", crt.toString(), "-validity", "365", "-rfc"));
        if (ext != null) {
            sign.add("-ext");
            sign.add(ext);
        }
        keytool(sign.toArray(String[]::new));
        keytool("-importcert", "-alias", "ca", "-keystore", keystore.toString(),
                "-file", caCert.toString(), "-noprompt", "-trustcacerts");
        keytool("-importcert", "-alias", alias, "-keystore", keystore.toString(),
                "-file", crt.toString(), "-noprompt");
    }

    private void keytool(String... args) throws IOException, InterruptedException {
        String exe = System.getProperty("os.name").toLowerCase().contains("win") ? "keytool.exe" : "keytool";
        Path bin = Path.of(System.getProperty("java.home"), "bin", exe);
        List<String> command = new ArrayList<>();
        command.add(bin.toString());
        command.addAll(List.of(args));
        command.addAll(List.of("-storetype", "PKCS12", "-storepass", PASSWORD, "-keypass", PASSWORD));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!process.waitFor(120, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IOException("keytool timed out: " + String.join(" ", args));
        }
        if (process.exitValue() != 0) {
            throw new IOException("keytool failed (" + String.join(" ", args) + "):\n" + output);
        }
    }
}