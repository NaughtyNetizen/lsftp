package com.lsftp.client.net;

import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.common.dto.UploadCompleteResponse;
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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 上传契约：RESUME_QUERY → INIT → 64KiB 分块（每块哈希）→ COMPLETE（整体哈希），以及断点续传。 */
class LsftpClientUploadTest {

    @TempDir
    Path temp;

    private StubLsftpServer stub;
    private LsftpClient client;

    @BeforeEach
    void setUp() throws IOException {
        stub = new StubLsftpServer();
        client = new LsftpClient(stub.baseUrl());
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
    }

    @AfterEach
    void tearDown() {
        client.close();
        stub.close();
    }

    private Path file(String name, int size) throws IOException {
        byte[] data = new byte[size];
        new Random(42 + size).nextBytes(data);
        Path p = temp.resolve(name);
        Files.write(p, data);
        return p;
    }

    private List<StubLsftpServer.RecordedRequest> chunks() {
        List<StubLsftpServer.RecordedRequest> out = new ArrayList<>();
        for (StubLsftpServer.RecordedRequest r : stub.requests()) {
            if (MessageType.UPLOAD_CHUNK.code().equals(r.type())) {
                out.add(r);
            }
        }
        return out;
    }

    @Test
    void smallFileUsesResumeQueryThenInitThenOneChunkThenComplete() throws IOException {
        Path p = file("hello.txt", 100);
        byte[] data = Files.readAllBytes(p);

        UploadCompleteResponse done = client.upload(p);

        assertEquals(100, done.size());
        assertEquals(Hashing.sha256Hex(data), done.sha256());
        assertArrayEquals(data, stub.file(done.fileId()).data());
        assertEquals("hello.txt", stub.file(done.fileId()).filename());

        List<String> types = stub.requests().stream().map(StubLsftpServer.RecordedRequest::type).toList();
        assertEquals(List.of(MessageType.LOGIN_REQUEST.code(), MessageType.RESUME_QUERY.code(),
                MessageType.UPLOAD_INIT.code(), MessageType.UPLOAD_CHUNK.code(),
                MessageType.UPLOAD_COMPLETE.code()), types);

        StubLsftpServer.RecordedRequest chunk = chunks().get(0);
        assertEquals("application/octet-stream", chunk.contentType());
        assertEquals(0, chunk.offset());
        assertEquals(Hashing.sha256Hex(data), chunk.chunkSha256());
        assertArrayEquals(data, chunk.body());
        assertEquals("keep-alive", chunk.connection());
        assertEquals(0, stub.pendingUploadCount());
    }

    @Test
    void largeFileIsSplitInto64KiBChunksWithPerChunkHash() throws IOException {
        int size = Protocol.CHUNK_SIZE * 2 + 1234;
        Path p = file("big.bin", size);
        byte[] data = Files.readAllBytes(p);

        UploadCompleteResponse done = client.upload(p);
        assertEquals(size, done.size());
        assertArrayEquals(data, stub.file(done.fileId()).data());

        List<StubLsftpServer.RecordedRequest> cs = chunks();
        assertEquals(3, cs.size());
        long offset = 0;
        for (int i = 0; i < cs.size(); i++) {
            StubLsftpServer.RecordedRequest c = cs.get(i);
            int expectedLen = (int) Math.min(Protocol.CHUNK_SIZE, size - offset);
            assertEquals(expectedLen, c.body().length, "chunk " + i + " length");
            assertEquals(offset, c.offset(), "chunk " + i + " offset");
            byte[] expected = Arrays.copyOfRange(data, (int) offset, (int) offset + expectedLen);
            assertArrayEquals(expected, c.body());
            assertEquals(Hashing.sha256Hex(expected), c.chunkSha256(), "chunk " + i + " sha256");
            offset += expectedLen;
        }
        assertEquals(size, offset);
        assertTrue(cs.get(2).body().length < Protocol.CHUNK_SIZE);
    }

    @Test
    void exactMultipleOfChunkSizeDoesNotSendEmptyChunk() throws IOException {
        Path p = file("exact.bin", Protocol.CHUNK_SIZE * 2);
        client.upload(p);
        assertEquals(2, chunks().size());
        for (StubLsftpServer.RecordedRequest c : chunks()) {
            assertEquals(Protocol.CHUNK_SIZE, c.body().length);
        }
    }

    @Test
    void emptyFileUploadsWithoutChunks() throws IOException {
        Path p = file("empty.txt", 0);
        UploadCompleteResponse done = client.upload(p);
        assertEquals(0, done.size());
        assertEquals(Hashing.sha256Hex(new byte[0]), done.sha256());
        assertTrue(chunks().isEmpty());
    }

    @Test
    void progressCallbackIsMonotonicAndEndsAtFileSize() throws IOException {
        int size = Protocol.CHUNK_SIZE + 7;
        Path p = file("progress.bin", size);
        List<Long> progress = new ArrayList<>();
        client.upload(p, progress::add);
        assertFalse(progress.isEmpty());
        assertEquals(size, progress.get(progress.size() - 1));
        for (int i = 1; i < progress.size(); i++) {
            assertTrue(progress.get(i) >= progress.get(i - 1), "progress must not go backwards");
        }
    }

    @Test
    void tamperedWholeFileHashIsRejected() throws IOException {
        Path p = file("tampered.bin", 5000);
        stub.tamperUploadCompleteSha = true;
        IOException e = assertThrows(IOException.class, () -> client.upload(p));
        assertTrue(e.getMessage().toLowerCase().contains("sha-256") || e.getMessage().toLowerCase().contains("sha256"),
                "message should mention hash mismatch: " + e.getMessage());
    }

    @Test
    void lyingChunkOffsetIsRejected() throws IOException {
        Path p = file("lying.bin", 1000);
        stub.lieAboutChunkOffset = true;
        IOException e = assertThrows(IOException.class, () -> client.upload(p));
        assertTrue(e.getMessage().contains("offset"), e.getMessage());
    }

    @Test
    void interruptedUploadResumesFromReceivedOffsetWithoutDuplicatingBytes() throws IOException {
        int size = Protocol.CHUNK_SIZE * 2 + 500;
        Path p = file("resume.bin", size);
        byte[] data = Files.readAllBytes(p);

        // 第二块在替身侧失败一次，模拟传输中断
        stub.failChunkAtOffset = Protocol.CHUNK_SIZE;
        assertThrows(LsftpServerException.class, () -> client.upload(p));
        assertEquals(1, stub.pendingUploadCount());

        // 重传：RESUME_QUERY 命中 → 从 receivedOffset 继续，不再发 UPLOAD_INIT
        int beforeRetry = stub.requests().size();
        UploadCompleteResponse done = client.upload(p);
        assertEquals(size, done.size());
        assertEquals(Hashing.sha256Hex(data), done.sha256());
        assertArrayEquals(data, stub.file(done.fileId()).data());

        assertEquals(1, stub.count(MessageType.UPLOAD_INIT.code()));
        assertEquals(2, stub.count(MessageType.RESUME_QUERY.code()));
        // 重传只发送剩余两块，起点正是服务端已收偏移，字节不重复
        List<StubLsftpServer.RecordedRequest> retryChunks = stub.requests().subList(beforeRetry, stub.requests().size())
                .stream()
                .filter(r -> MessageType.UPLOAD_CHUNK.code().equals(r.type()))
                .toList();
        assertEquals(List.of((long) Protocol.CHUNK_SIZE, (long) Protocol.CHUNK_SIZE * 2),
                retryChunks.stream().map(StubLsftpServer.RecordedRequest::offset).toList());
        assertEquals(0, stub.pendingUploadCount());
    }

    @Test
    void resumeWithAllBytesReceivedSendsNoChunksAndCompletes() throws IOException {
        int size = Protocol.CHUNK_SIZE + 500; // 非块对齐：最后一块是残块
        Path p = file("stuck.bin", size);
        byte[] data = Files.readAllBytes(p);

        // 所有分块已收齐，但 COMPLETE 失败一次：服务端 receivedOffset == size（非对齐）
        stub.failCompleteOnce = true;
        assertThrows(LsftpServerException.class, () -> client.upload(p));
        assertEquals(1, stub.pendingUploadCount());

        // 重传：RESUME_QUERY 返回 offset==size，客户端必须直接收尾而不是拒绝偏移
        int beforeRetry = stub.requests().size();
        UploadCompleteResponse done = client.upload(p);
        assertEquals(size, done.size());
        assertEquals(Hashing.sha256Hex(data), done.sha256());
        assertArrayEquals(data, stub.file(done.fileId()).data());

        List<StubLsftpServer.RecordedRequest> retryChunks = stub.requests().subList(beforeRetry, stub.requests().size())
                .stream()
                .filter(r -> MessageType.UPLOAD_CHUNK.code().equals(r.type()))
                .toList();
        assertTrue(retryChunks.isEmpty(), "all bytes already received: no chunk may be resent");
        assertEquals(0, stub.pendingUploadCount());
    }

    @Test
    void invalidFileNameIsRejectedBeforeAnyRequest() throws IOException {
        Path p = file("..txt", 10);
        long before = stub.requests().size();
        assertThrows(IOException.class, () -> client.upload(p));
        assertEquals(before, stub.requests().size());
    }
}