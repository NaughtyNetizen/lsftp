package com.lsftp.client.transfer;

import com.lsftp.client.net.LsftpClient;
import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.common.dto.FileEntry;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 并发传输任务表：多文件上传/下载、进度、失败记录与断点续传重提。 */
class TransferManagerTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    @TempDir
    Path temp;

    private StubLsftpServer stub;
    private LsftpClient client;
    private TransferManager manager;

    @BeforeEach
    void setUp() throws IOException {
        stub = new StubLsftpServer();
        client = new LsftpClient(stub.baseUrl());
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
        manager = new TransferManager(client);
    }

    @AfterEach
    void tearDown() {
        manager.close();
        client.close();
        stub.close();
    }

    private Path file(String name, int size) throws IOException {
        byte[] data = new byte[size];
        new Random(11 + size).nextBytes(data);
        Path p = temp.resolve(name);
        Files.write(p, data);
        return p;
    }

    private TransferTask await(String taskId) throws InterruptedException {
        TransferTask t = manager.await(taskId, TIMEOUT);
        assertNotEquals(TransferTask.Status.RUNNING, t.status(), "task did not finish: " + t.error());
        return t;
    }

    @Test
    void uploadTaskCompletesWithProgressAndHash() throws Exception {
        int size = Protocol.CHUNK_SIZE * 3 + 11;
        Path p = file("up.bin", size);
        String id = manager.submitUpload(p);

        TransferTask t = await(id);
        assertEquals(TransferTask.Status.COMPLETED, t.status());
        assertEquals(TransferTask.Direction.UPLOAD, t.direction());
        assertEquals("up.bin", t.filename());
        assertEquals(size, t.totalBytes());
        assertEquals(size, t.bytesDone());
        assertEquals(100, t.progressPercent());
        assertNull(t.error());
        assertEquals(id, t.id());

        List<FileEntry> files = client.catalog().files();
        assertEquals(1, files.size());
        assertEquals(Hashing.sha256Hex(Files.readAllBytes(p)), files.get(0).sha256());
    }

    @Test
    void downloadTaskCompletesAndLeavesNoPartialFile() throws Exception {
        byte[] data = new byte[Protocol.CHUNK_SIZE * 2 + 5];
        new Random(3).nextBytes(data);
        String fileId = stub.seedFile("alice", "down.bin", data);
        Path destDir = temp.resolve("downloads");
        Files.createDirectories(destDir);

        String id = manager.submitDownload(fileId, destDir);
        TransferTask t = await(id);

        assertEquals(TransferTask.Status.COMPLETED, t.status());
        assertEquals(TransferTask.Direction.DOWNLOAD, t.direction());
        assertEquals("down.bin", t.filename());
        assertEquals(data.length, t.totalBytes());
        assertEquals(data.length, t.bytesDone());
        assertNull(t.error());
        assertArrayEquals(data, Files.readAllBytes(destDir.resolve("down.bin")));
        try (var listing = Files.list(destDir)) {
            assertEquals(1, listing.count(), "不得留下 .part 半成品");
        }
    }

    @Test
    void fourFilesTransferConcurrently() throws Exception {
        List<Path> paths = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            paths.add(file("concurrent-" + i + ".bin", Protocol.CHUNK_SIZE * 2 + i * 37));
        }
        List<String> ids = new ArrayList<>();
        for (Path p : paths) {
            ids.add(manager.submitUpload(p));
        }
        assertEquals(4, ids.stream().distinct().count());
        for (int i = 0; i < ids.size(); i++) {
            TransferTask t = await(ids.get(i));
            assertEquals(TransferTask.Status.COMPLETED, t.status(), t.error());
            assertEquals(paths.get(i).getFileName().toString(), t.filename());
        }
        assertEquals(4, stub.fileCount());
        List<FileEntry> remote = client.catalog().files();
        assertEquals(4, remote.size());
        for (Path p : paths) {
            String sha = Hashing.sha256Hex(Files.readAllBytes(p));
            assertTrue(remote.stream().anyMatch(f -> f.filename().equals(p.getFileName().toString())
                    && f.sha256().equals(sha)), "missing or corrupt: " + p);
        }
    }

    @Test
    void failedUploadIsResumedFromServerOffset() throws Exception {
        int size = Protocol.CHUNK_SIZE * 2 + 100;
        Path p = file("resume-up.bin", size);
        stub.failChunkAtOffset = Protocol.CHUNK_SIZE;

        String id = manager.submitUpload(p);
        TransferTask failed = await(id);
        assertEquals(TransferTask.Status.FAILED, failed.status());
        assertTrue(failed.error() != null && failed.error().contains("5001"), failed.error());
        assertEquals(Protocol.CHUNK_SIZE, failed.bytesDone());

        String resumedId = manager.resume(id);
        assertEquals(id, resumedId);
        TransferTask done = await(id);
        assertEquals(TransferTask.Status.COMPLETED, done.status(), done.error());
        assertEquals(size, done.bytesDone());
        assertNull(done.error());
        assertEquals(1, stub.count(MessageType.UPLOAD_INIT.code()), "续传不得重新 INIT");
        assertEquals(2, stub.count(MessageType.RESUME_QUERY.code()));
        assertEquals(Hashing.sha256Hex(Files.readAllBytes(p)), client.catalog().files().get(0).sha256());
    }

    @Test
    void failedDownloadIsResumedWithBlockAlignedOffset() throws Exception {
        byte[] data = new byte[Protocol.CHUNK_SIZE * 2 + 100];
        new Random(5).nextBytes(data);
        String fileId = stub.seedFile("alice", "resume-down.bin", data);
        Path destDir = temp.resolve("dl");
        Files.createDirectories(destDir);
        // 第一次只送到 CHUNK+500（非块对齐），模拟中断
        stub.truncateDownloadAfterBytes = Protocol.CHUNK_SIZE + 500;

        String id = manager.submitDownload(fileId, destDir);
        TransferTask failed = await(id);
        assertEquals(TransferTask.Status.FAILED, failed.status());
        assertTrue(failed.error() != null, "failed task must record error");

        stub.truncateDownloadAfterBytes = -1;
        manager.resume(id);
        TransferTask done = await(id);
        assertEquals(TransferTask.Status.COMPLETED, done.status(), done.error());
        assertArrayEquals(data, Files.readAllBytes(destDir.resolve("resume-down.bin")));

        List<Long> offsets = stub.requests().stream()
                .filter(r -> MessageType.FILE_REQUEST.code().equals(r.type()))
                .map(r -> com.lsftp.common.codec.FrameCodec.decode(r.body(),
                        com.lsftp.common.dto.FileRequest.class).offset())
                .toList();
        assertEquals(List.of(0L, (long) Protocol.CHUNK_SIZE), offsets, "续传偏移必须块对齐且不重复下载");
    }

    @Test
    void failedUploadCanBeResumedAfterServerError() throws Exception {
        Path p = file("err-up.bin", 1000);
        stub.forcedErrorType = MessageType.UPLOAD_INIT.code();
        String id = manager.submitUpload(p);
        TransferTask failed = await(id);
        assertEquals(TransferTask.Status.FAILED, failed.status());
        assertTrue(failed.error().contains("4031"), failed.error());

        stub.forcedErrorType = null;
        manager.resume(id);
        assertEquals(TransferTask.Status.COMPLETED, await(id).status());
    }

    @Test
    void invalidRemoteFileNameFailsDownloadWithoutWritingOutsideDestDir() throws Exception {
        String fileId = stub.seedFile("alice", "..evil", new byte[]{1, 2, 3});
        Path destDir = temp.resolve("safe");
        Files.createDirectories(destDir);

        TransferTask t = await(manager.submitDownload(fileId, destDir));
        assertEquals(TransferTask.Status.FAILED, t.status());
        assertTrue(t.error().toLowerCase().contains("file name"), t.error());
        try (var listing = Files.list(destDir)) {
            assertEquals(0, listing.count());
        }
    }

    @Test
    void resumeRejectsUnknownAndNonFailedTasks() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> manager.resume("no-such-task"));
        Path p = file("ok.bin", 10);
        String id = manager.submitUpload(p);
        await(id);
        assertThrows(IllegalStateException.class, () -> manager.resume(id));
    }

    @Test
    void tasksSnapshotIsUnmodifiableAndStable() throws Exception {
        Path p = file("snapshot.bin", Protocol.CHUNK_SIZE);
        String id = manager.submitUpload(p);
        await(id);
        List<TransferTask> snapshot = manager.tasks();
        assertEquals(1, snapshot.size());
        assertThrows(UnsupportedOperationException.class, () -> snapshot.add(null));
        assertEquals(TransferTask.Status.COMPLETED, snapshot.get(0).status());
        assertEquals(100, snapshot.get(0).progressPercent());
    }

    @Test
    void emptyFileProgressIsHundredWhenCompleted() throws Exception {
        Path p = file("empty.bin", 0);
        TransferTask t = await(manager.submitUpload(p));
        assertEquals(TransferTask.Status.COMPLETED, t.status());
        assertEquals(0, t.totalBytes());
        assertEquals(100, t.progressPercent());
    }
}