package com.lsftp.client.net;

import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.DeleteResponse;
import com.lsftp.common.dto.HeartbeatResponse;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.dto.LogoutResponse;
import com.lsftp.common.dto.RegisterResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 会话层契约：注册/登录/注销/目录/删除/心跳、Token 携带、Seq 严格单调、长连接报头、错误帧。 */
class LsftpClientSessionTest {

    private StubLsftpServer stub;
    private LsftpClient client;

    @BeforeEach
    void setUp() throws IOException {
        stub = new StubLsftpServer();
        client = new LsftpClient(stub.baseUrl());
    }

    @AfterEach
    void tearDown() {
        client.close();
        stub.close();
    }

    @Test
    void registerLoginAndSessionFrames() throws IOException {
        RegisterResponse reg = client.register("alice", "secret123");
        assertEquals("alice", reg.username());

        LoginResponse login = client.login("alice", "secret123");
        assertNotNull(login.token());
        assertFalse(login.token().isBlank());
        assertEquals("USER", login.role());
        assertEquals(Protocol.TOKEN_TTL_SECONDS, login.expiresInSeconds());
        assertEquals(login.token(), client.token());

        CatalogResponse empty = client.catalog();
        assertTrue(empty.files().isEmpty());

        String fileId = stub.seedFile("alice", "notes.txt", "hello lsftp".getBytes(StandardCharsets.UTF_8));
        CatalogResponse one = client.catalog();
        assertEquals(1, one.files().size());
        assertEquals(fileId, one.files().get(0).fileId());
        assertEquals("notes.txt", one.files().get(0).filename());

        HeartbeatResponse beat = client.heartbeat();
        assertTrue(beat.serverTime() > 0);

        DeleteResponse del = client.delete(fileId);
        assertTrue(del.deleted());
        assertTrue(client.catalog().files().isEmpty());

        LogoutResponse out = client.logout();
        assertTrue(out.ok());
        assertNull(client.token());
    }

    @Test
    void everyRequestIsKeepAliveWithVersionAndTimestamp() throws IOException {
        client.register("bob", "secret123");
        client.login("bob", "secret123");
        client.catalog();
        client.heartbeat();

        List<StubLsftpServer.RecordedRequest> all = stub.requests();
        assertEquals(4, all.size());
        for (StubLsftpServer.RecordedRequest r : all) {
            // 课程 PDF p36 硬性要求：显式长连接报头，禁止一次请求即关连接
            assertEquals("keep-alive", r.connection(), "type " + r.type());
            assertTrue(r.timestamp() > 0, "timestamp header required");
            assertTrue(Math.abs(System.currentTimeMillis() - r.timestamp()) < Protocol.TIMESTAMP_WINDOW_MS);
        }
    }

    @Test
    void controlFramesUseJsonContentType() throws IOException {
        client.register("carol", "secret123");
        client.login("carol", "secret123");
        client.catalog();
        for (StubLsftpServer.RecordedRequest r : stub.requests()) {
            assertEquals("application/json", r.contentType());
        }
    }

    @Test
    void registerAndLoginAreSessionFree() throws IOException {
        client.register("dave", "secret123");
        client.login("dave", "secret123");
        List<StubLsftpServer.RecordedRequest> all = stub.requests();
        assertEquals(MessageType.REGISTER_REQUEST.code(), all.get(0).type());
        assertEquals(MessageType.LOGIN_REQUEST.code(), all.get(1).type());
        assertNull(all.get(0).token());
        assertNull(all.get(1).token());
        assertEquals(-1, all.get(0).seq());
        assertEquals(-1, all.get(1).seq());
    }

    @Test
    void seqStartsAtOneAndStrictlyIncreases() throws IOException {
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
        client.catalog();
        client.heartbeat();
        client.catalog();
        client.heartbeat();

        List<Long> seqs = stub.requests().stream()
                .filter(r -> r.seq() > 0)
                .map(StubLsftpServer.RecordedRequest::seq)
                .toList();
        assertEquals(List.of(1L, 2L, 3L, 4L), seqs);
        for (StubLsftpServer.RecordedRequest r : stub.requests()) {
            if (r.seq() > 0) {
                assertEquals(client.token(), r.token());
            }
        }
    }

    @Test
    void seqResetsOnNewLogin() throws IOException {
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
        client.catalog();
        client.logout();
        client.login("alice", "secret123");
        client.catalog();

        List<StubLsftpServer.RecordedRequest> all = stub.requests();
        StubLsftpServer.RecordedRequest lastCatalog = all.get(all.size() - 1);
        assertEquals(MessageType.CATALOG_REQUEST.code(), lastCatalog.type());
        assertEquals(1L, lastCatalog.seq());
    }

    @Test
    void sequentialRequestsReuseOnePersistentConnection() throws IOException {
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
        for (int i = 0; i < 6; i++) {
            client.heartbeat();
        }
        // 课程 PDF p36：长连接复用，禁止一次请求即关连接。同一客户端端口 == 同一条 TCP 连接。
        long distinctConnections = stub.requests().stream()
                .map(StubLsftpServer.RecordedRequest::remotePort)
                .distinct()
                .count();
        assertEquals(1, distinctConnections, "所有帧必须复用同一条持久连接");
    }

    @Test
    void loginFailureBecomesServerException() {
        stub.rejectLogin = true;
        LsftpServerException e = assertThrows(LsftpServerException.class,
                () -> client.login("alice", "wrongpass1"));
        assertEquals(ErrorCode.UNAUTHORIZED.code(), e.code());
        assertTrue(e.getMessage().contains("bad credentials"));
    }

    @Test
    void errorFrameOnCatalogBecomesServerException() throws IOException {
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
        stub.forcedErrorType = MessageType.CATALOG_REQUEST.code();
        stub.forcedErrorCode = ErrorCode.FORBIDDEN.code();
        LsftpServerException e = assertThrows(LsftpServerException.class, () -> client.catalog());
        assertEquals(ErrorCode.FORBIDDEN.code(), e.code());
        assertTrue(e.getMessage().contains("forced stub error"));
    }

    @Test
    void callingWithoutTokenIsUnauthorized() {
        LsftpServerException e = assertThrows(LsftpServerException.class, () -> client.catalog());
        assertEquals(ErrorCode.UNAUTHORIZED.code(), e.code());
    }

    @Test
    void logoutInvalidatesToken() throws IOException {
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
        client.logout();
        LsftpServerException e = assertThrows(LsftpServerException.class, () -> client.catalog());
        assertEquals(ErrorCode.UNAUTHORIZED.code(), e.code());
    }
}