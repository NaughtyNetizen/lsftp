package com.lsftp.client.net;

import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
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

/** 下载契约：FILE_REQUEST(offset 块对齐) → FILE_CONTENT 流式落盘 + 端到端 SHA-256 校验 + 续传拼接。 */
class LsftpClientDownloadTest {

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

    private byte[] data(int size) {
        byte[] d = new byte[size];
        new Random(7 + size).nextBytes(d);
        return d;
    }

    private StubLsftpServer.RecordedRequest lastFileRequest() {
        List<StubLsftpServer.RecordedRequest> all = stub.requests();
        for (int i = all.size() - 1; i >= 0; i--) {
            if (MessageType.FILE_REQUEST.code().equals(all.get(i).type())) {
                return all.get(i);
            }
        }
        throw new AssertionError("no FILE_REQUEST recorded");
    }

    @Test
    void downloadFromZeroWritesFileAndVerifiesHash() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 3 + 17);
        String fileId = stub.seedFile("alice", "data.bin", d);
        Path dest = temp.resolve("data.bin");

        DownloadResult result = client.download(fileId, 0, dest);

        assertEquals(fileId, result.fileId());
        assertEquals("data.bin", result.filename());
        assertEquals(d.length, result.size());
        assertEquals(Hashing.sha256Hex(d), result.sha256());
        assertEquals(dest, result.path());
        assertArrayEquals(d, Files.readAllBytes(dest));

        FileRequest sent = FrameCodec.decode(lastFileRequest().body(), FileRequest.class);
        assertEquals(fileId, sent.fileId());
        assertEquals(0, sent.offset());
        assertEquals("keep-alive", lastFileRequest().connection());
    }

    @Test
    void downloadDecodesUrlEncodedUtf8FileName() throws IOException {
        byte[] d = "内容 content".getBytes(StandardCharsets.UTF_8);
        String fileId = stub.seedFile("alice", "报告 v1.txt", d);
        DownloadResult result = client.download(fileId, 0, temp.resolve("out.txt"));
        assertEquals("报告 v1.txt", result.filename());
        assertArrayEquals(d, Files.readAllBytes(temp.resolve("out.txt")));
    }

    @Test
    void downloadResumesFromBlockAlignedOffsetAndConcatenates() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 2 + 999);
        String fileId = stub.seedFile("alice", "resume.bin", d);
        Path dest = temp.resolve("resume.bin");
        // 本地已有前缀（上一次中断留下的部分文件）
        Files.write(dest, Arrays.copyOfRange(d, 0, Protocol.CHUNK_SIZE));

        DownloadResult result = client.download(fileId, Protocol.CHUNK_SIZE, dest);

        assertEquals(d.length, result.size());
        assertArrayEquals(d, Files.readAllBytes(dest));
        assertEquals(Protocol.CHUNK_SIZE, FrameCodec.decode(lastFileRequest().body(), FileRequest.class).offset());
    }

    @Test
    void downloadProgressStartsAtOffsetAndEndsAtSize() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 2);
        String fileId = stub.seedFile("alice", "progress.bin", d);
        Path dest = temp.resolve("progress.bin");
        Files.write(dest, Arrays.copyOfRange(d, 0, Protocol.CHUNK_SIZE));

        List<Long> progress = new ArrayList<>();
        client.download(fileId, Protocol.CHUNK_SIZE, dest, progress::add);

        assertFalse(progress.isEmpty());
        assertEquals(Protocol.CHUNK_SIZE, progress.get(0));
        assertEquals(d.length, progress.get(progress.size() - 1));
        for (int i = 1; i < progress.size(); i++) {
            assertTrue(progress.get(i) >= progress.get(i - 1));
        }
    }

    @Test
    void unalignedOffsetIsRejectedLocally() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 2);
        String fileId = stub.seedFile("alice", "unaligned.bin", d);
        long before = stub.requests().size();
        assertThrows(IOException.class, () -> client.download(fileId, 12345, temp.resolve("x.bin")));
        assertEquals(before, stub.requests().size());
    }

    @Test
    void prefixLengthMismatchIsRejectedLocally() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 2);
        String fileId = stub.seedFile("alice", "mismatch.bin", d);
        Path dest = temp.resolve("mismatch.bin");
        Files.write(dest, Arrays.copyOfRange(d, 0, 100));
        long before = stub.requests().size();
        assertThrows(IOException.class, () -> client.download(fileId, Protocol.CHUNK_SIZE, dest));
        assertEquals(before, stub.requests().size());
    }

    @Test
    void tamperedDownloadHashDeletesPartialFile() throws IOException {
        byte[] d = data(5000);
        String fileId = stub.seedFile("alice", "tampered.bin", d);
        Path dest = temp.resolve("tampered.bin");
        stub.tamperDownloadSha = true;

        IOException e = assertThrows(IOException.class, () -> client.download(fileId, 0, dest));
        assertTrue(e.getMessage().toLowerCase().contains("sha-256"), e.getMessage());
        assertFalse(Files.exists(dest), "半成品必须删除");
    }

    @Test
    void tamperedHashOnResumedDownloadAlsoDeletesPartialFile() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE + 10);
        String fileId = stub.seedFile("alice", "tampered-resume.bin", d);
        Path dest = temp.resolve("tampered-resume.bin");
        Files.write(dest, Arrays.copyOfRange(d, 0, Protocol.CHUNK_SIZE));
        stub.tamperDownloadSha = true;

        assertThrows(IOException.class, () -> client.download(fileId, Protocol.CHUNK_SIZE, dest));
        assertFalse(Files.exists(dest));
    }

    @Test
    void missingFileBecomesServerException() {
        LsftpServerException e = assertThrows(LsftpServerException.class,
                () -> client.download("no-such-file", 0, temp.resolve("none.bin")));
        assertEquals(ErrorCode.NOT_FOUND.code(), e.code());
    }

    @Test
    void offsetBeyondSizeBecomesServerException() throws IOException {
        byte[] d = data(10);
        String fileId = stub.seedFile("alice", "small.bin", d);
        LsftpServerException e = assertThrows(LsftpServerException.class,
                () -> client.fileRequest(fileId, Protocol.CHUNK_SIZE));
        assertEquals(ErrorCode.BAD_REQUEST.code(), e.code());
    }

    @Test
    void resumeWithoutLocalPartialFileIsRejectedLocally() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 2);
        String fileId = stub.seedFile("alice", "absent.bin", d);
        long before = stub.requests().size();
        assertThrows(IOException.class, () -> client.download(fileId, Protocol.CHUNK_SIZE, temp.resolve("absent.bin")));
        assertEquals(before, stub.requests().size());
    }

    @Test
    void emptyFileDownloadsToEmptyFile() throws IOException {
        String fileId = stub.seedFile("alice", "empty.bin", new byte[0]);
        Path dest = temp.resolve("empty.bin");
        DownloadResult result = client.download(fileId, 0, dest);
        assertEquals(0, result.size());
        assertEquals(0, Files.size(dest));
        assertEquals(Hashing.sha256Hex(new byte[0]), result.sha256());
    }

    @Test
    void truncatedDownloadKeepsPartialFileForResume() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE * 2);
        String fileId = stub.seedFile("alice", "truncated.bin", d);
        Path dest = temp.resolve("truncated.bin");
        stub.truncateDownloadAfterBytes = Protocol.CHUNK_SIZE + 500;

        assertThrows(IOException.class, () -> client.download(fileId, 0, dest));
        // 传输中断（非哈希不符）保留部分文件，供块对齐续传
        assertEquals(Protocol.CHUNK_SIZE + 500, Files.size(dest));
    }

    @Test
    void fileRequestExposesStreamingResponse() throws IOException {
        byte[] d = data(Protocol.CHUNK_SIZE + 5);
        String fileId = stub.seedFile("alice", "stream.bin", d);
        HttpResponse<InputStream> resp = client.fileRequest(fileId, 0);
        assertEquals(200, resp.statusCode());
        assertEquals(MessageType.FILE_CONTENT.code(), resp.headers().firstValue(Protocol.H_TYPE).orElseThrow());
        assertEquals(String.valueOf(d.length), resp.headers().firstValue(Protocol.H_FILE_SIZE).orElseThrow());
        assertEquals(Hashing.sha256Hex(d), resp.headers().firstValue(Protocol.H_FILE_SHA256).orElseThrow());
        try (InputStream in = resp.body()) {
            assertArrayEquals(d, in.readAllBytes());
        }
    }
}