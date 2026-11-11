package com.lsftp.client.net;

import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.client.stub.TestPki;
import com.lsftp.common.util.Hashing;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * mTLS 与证书校验：合法客户端证书可完成业务；伪 CA / 缺失客户端证书必须握手失败。
 * 证明客户端没有 trust-all、没有关闭证书校验（设计文档 §4 MITM 防护）。
 */
class LsftpClientTlsTest {

    @TempDir
    static Path pkiDir;

    @TempDir
    Path work;

    private static TestPki pki;
    private static StubLsftpServer stub;

    @BeforeAll
    static void startTlsStub() throws Exception {
        pki = new TestPki(pkiDir);
        SSLContext serverContext = TlsContexts.fromPkcs12(pki.serverKeystore, TestPki.PASSWORD.toCharArray(),
                pki.truststore, TestPki.PASSWORD.toCharArray());
        stub = new StubLsftpServer(serverContext);
        stub.seedUser("alice", "secret123");
    }

    @AfterAll
    static void stopTlsStub() {
        if (stub != null) {
            stub.close();
        }
    }

    private LsftpClient client() throws IOException {
        return new LsftpClient(stub.baseUrl(), pki.clientKeystore, TestPki.PASSWORD,
                pki.truststore, TestPki.PASSWORD);
    }

    @Test
    void mtlsSessionUploadAndDownloadOverHttps() throws Exception {
        byte[] data = new byte[150_000];
        new Random(17).nextBytes(data);
        Path local = work.resolve("tls.bin");
        Files.write(local, data);

        try (LsftpClient client = client()) {
            assertTrue(stub.baseUrl().startsWith("https://"));
            client.login("alice", "secret123");
            var done = client.upload(local);
            assertEquals(data.length, done.size());
            assertEquals(Hashing.sha256Hex(data), done.sha256());

            Path back = work.resolve("back.bin");
            client.download(done.fileId(), 0, back);
            assertArrayEquals(data, Files.readAllBytes(back));
        }
    }

    @Test
    void serverCertificateFromUntrustedCaIsRejected() throws Exception {
        try (LsftpClient client = new LsftpClient(stub.baseUrl(), pki.clientKeystore, TestPki.PASSWORD,
                pki.unrelatedKeystore, TestPki.PASSWORD)) {
            IOException e = assertThrows(IOException.class, () -> client.login("alice", "secret123"));
            assertTrue(isTlsFailure(e), "必须是证书校验失败: " + e);
        }
    }

    @Test
    void missingClientCertificateIsRejectedByServer() throws Exception {
        try (LsftpClient client = new LsftpClient(stub.baseUrl(), null, null,
                pki.truststore, TestPki.PASSWORD)) {
            assertThrows(IOException.class, () -> client.login("alice", "secret123"));
        }
    }

    @Test
    void wrongKeystorePasswordFails() {
        assertThrows(IOException.class, () -> new LsftpClient(stub.baseUrl(), pki.clientKeystore, "wrong-password",
                pki.truststore, TestPki.PASSWORD));
    }

    @Test
    void httpsWithoutTlsMaterialIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new LsftpClient(stub.baseUrl()));
    }

    private static boolean isTlsFailure(Throwable t) {
        for (Throwable cur = t; cur != null; cur = cur.getCause()) {
            if (cur instanceof SSLException) {
                return true;
            }
            String m = cur.getMessage();
            if (m != null && (m.contains("PKIX") || m.contains("certificate") || m.contains("SSL")
                    || m.contains("handshake"))) {
                return true;
            }
            if (cur.getCause() == cur) {
                break;
            }
        }
        return false;
    }
}