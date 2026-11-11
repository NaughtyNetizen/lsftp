package com.lsftp.client.net;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

/**
 * 从 PKCS12 材料构建 SSLContext：keystore = 客户端证书（mTLS 节点身份），truststore = CA（校验服务端证书链）。
 *
 * <p>安全要求：绝不使用 trust-all / 关闭主机名校验的 TrustManager。信任锚只来自显式传入的 CA truststore，
 * 因此自签伪证书或无证书握手都会失败（设计文档 §4 MITM 防护）。</p>
 */
public final class TlsContexts {

    private TlsContexts() {
    }

    /**
     * @param keystore           客户端 PKCS12（可为 null，表示不出示客户端证书，仅用于本地测试）
     * @param keystorePassword   keystore 口令
     * @param truststore         CA PKCS12（可为 null，表示使用 JVM 默认信任库，仍然做完整证书校验）
     * @param truststorePassword truststore 口令
     */
    public static SSLContext fromPkcs12(Path keystore, char[] keystorePassword,
                                        Path truststore, char[] truststorePassword) throws IOException {
        try {
            KeyManagerFactory kmf = null;
            if (keystore != null) {
                KeyStore ks = load(keystore, keystorePassword);
                kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
                kmf.init(ks, keystorePassword);
            }
            TrustManagerFactory tmf = null;
            if (truststore != null) {
                KeyStore ts = load(truststore, truststorePassword);
                tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ts);
            }
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf == null ? null : kmf.getKeyManagers(),
                    tmf == null ? null : tmf.getTrustManagers(),
                    null);
            return ctx;
        } catch (GeneralSecurityException e) {
            throw new IOException("failed to initialise TLS material: " + e.getMessage(), e);
        }
    }

    private static KeyStore load(Path path, char[] password) throws IOException, GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(path)) {
            store.load(in, password);
        }
        return store;
    }
}