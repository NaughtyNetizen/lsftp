package com.lsftp.server.web;

import com.lsftp.common.dto.CatalogRequest;
import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.util.Hashing;
import org.junit.jupiter.api.Test;

import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Multi-user concurrency (design doc §6.3): two users upload and download their own files at the
 * same time through the shared frame endpoint; every byte and SHA-256 must stay consistent and
 * catalogs must remain isolated per owner.
 */
class ConcurrentTransferIntegrationTest extends AbstractFrameIntegrationTest {

    @Test
    void twoUsersUploadAndDownloadConcurrentlyWithConsistentHashes() throws Exception {
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Callable<String> userA = () -> runTransfer("conc_alice", "a.bin", 300 * 1024);
            Callable<String> userB = () -> runTransfer("conc_bob", "b.bin", 256 * 1024 + 777);
            Future<String> fa = pool.submit(userA);
            Future<String> fb = pool.submit(userB);
            assertThat(fa.get(120, TimeUnit.SECONDS)).isEqualTo("ok");
            assertThat(fb.get(120, TimeUnit.SECONDS)).isEqualTo("ok");
        }
    }

    private String runTransfer(String username, String filename, int size) throws Exception {
        TestSession session = newSession(username);
        byte[] data = randomBytes(size);
        String sha = Hashing.sha256Hex(data);

        UploadCompleteResponse done = uploadFully(session, filename, data);
        assertThat(done.sha256()).isEqualTo(sha);

        byte[] downloaded = download(session, done.fileId(), 0);
        assertThat(downloaded).isEqualTo(data);
        assertThat(Hashing.sha256Hex(downloaded)).isEqualTo(sha);

        CatalogResponse catalog = control(session, MessageType.CATALOG_REQUEST, new CatalogRequest(),
                MessageType.CATALOG_RESPONSE, CatalogResponse.class);
        assertThat(catalog.files()).hasSize(1);
        assertThat(catalog.files().get(0).filename()).isEqualTo(filename);
        return "ok";
    }
}