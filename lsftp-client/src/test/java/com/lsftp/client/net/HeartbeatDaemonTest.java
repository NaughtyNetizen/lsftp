package com.lsftp.client.net;

import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 心跳守护线程（课程 PDF p36：长连接由守护进程维护直至手动关闭）。
 * 测试注入短间隔，验证按间隔发送、失败只告警不崩溃、stop 后不再发送。
 */
class HeartbeatDaemonTest {

    private StubLsftpServer stub;
    private LsftpClient client;
    private HeartbeatDaemon daemon;

    @BeforeEach
    void setUp() throws IOException {
        stub = new StubLsftpServer();
        client = new LsftpClient(stub.baseUrl());
        stub.seedUser("alice", "secret123");
        client.login("alice", "secret123");
    }

    @AfterEach
    void tearDown() {
        if (daemon != null) {
            daemon.close();
        }
        client.close();
        stub.close();
    }

    @Test
    void defaultIntervalIsProtocolConstant() {
        daemon = new HeartbeatDaemon(client);
        assertEquals(Duration.ofSeconds(Protocol.HEARTBEAT_INTERVAL_SECONDS), daemon.interval());
        assertFalse(daemon.isRunning());
    }

    @Test
    void sendsHeartbeatsAtInjectedIntervalUntilStopped() throws Exception {
        daemon = new HeartbeatDaemon(client, 100, TimeUnit.MILLISECONDS, msg -> {
        });
        daemon.start();
        assertTrue(daemon.isRunning());
        assertTrue(stub.awaitCount(MessageType.HEARTBEAT_REQUEST.code(), 3, 5000), "expected >=3 heartbeats");

        List<StubLsftpServer.RecordedRequest> beats = stub.requests().stream()
                .filter(r -> MessageType.HEARTBEAT_REQUEST.code().equals(r.type()))
                .toList();
        long previous = 0;
        for (StubLsftpServer.RecordedRequest r : beats) {
            assertTrue(r.seq() > previous, "heartbeat seq must strictly increase");
            previous = r.seq();
            assertEquals(client.token(), r.token());
            assertEquals("keep-alive", r.connection());
        }

        daemon.stop();
        assertFalse(daemon.isRunning());
        long after = stub.count(MessageType.HEARTBEAT_REQUEST.code());
        Thread.sleep(400);
        assertEquals(after, stub.count(MessageType.HEARTBEAT_REQUEST.code()), "stop 后不得再发心跳");
        daemon.stop(); // 幂等
    }

    @Test
    void heartbeatThreadIsDaemon() throws Exception {
        daemon = new HeartbeatDaemon(client, 100, TimeUnit.MILLISECONDS, msg -> {
        });
        daemon.start();
        assertTrue(stub.awaitCount(MessageType.HEARTBEAT_REQUEST.code(), 1, 5000));
        boolean daemonThread = Thread.getAllStackTraces().keySet().stream()
                .anyMatch(t -> t.getName().startsWith("lsftp-heartbeat") && t.isDaemon());
        assertTrue(daemonThread, "心跳线程必须是守护线程");
    }

    @Test
    void heartbeatFailureOnlyWarnsAndKeepsRunning() throws Exception {
        List<String> warnings = new CopyOnWriteArrayList<>();
        daemon = new HeartbeatDaemon(client, 100, TimeUnit.MILLISECONDS, warnings::add);
        stub.forcedErrorType = MessageType.HEARTBEAT_REQUEST.code();
        stub.forcedErrorCode = ErrorCode.RATE_LIMITED.code();
        daemon.start();

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (warnings.size() < 2 && System.nanoTime() < deadline) {
            Thread.sleep(20);
        }
        assertTrue(warnings.size() >= 2, "心跳失败应持续告警而不是崩溃");
        assertTrue(warnings.get(0).contains(String.valueOf(ErrorCode.RATE_LIMITED.code()))
                || warnings.get(0).contains("4291"), warnings.get(0));
        assertTrue(daemon.isRunning());
        assertTrue(daemon.failureCount() >= 2);

        // 故障恢复后心跳继续成功
        long before = stub.count(MessageType.HEARTBEAT_REQUEST.code());
        stub.forcedErrorType = null;
        assertTrue(stub.awaitCount(MessageType.HEARTBEAT_REQUEST.code(), (int) before + 2, 5000));
    }

    @Test
    void canRestartAfterStop() throws Exception {
        daemon = new HeartbeatDaemon(client, 80, TimeUnit.MILLISECONDS, msg -> {
        });
        daemon.start();
        assertTrue(stub.awaitCount(MessageType.HEARTBEAT_REQUEST.code(), 1, 5000));
        daemon.stop();
        int after = (int) stub.count(MessageType.HEARTBEAT_REQUEST.code());
        daemon.start(); // logout 后重新 login 的场景
        assertTrue(daemon.isRunning());
        assertTrue(stub.awaitCount(MessageType.HEARTBEAT_REQUEST.code(), after + 1, 5000));
    }

    @Test
    void noHeartbeatWithoutSession() throws Exception {
        client.logout();
        daemon = new HeartbeatDaemon(client, 50, TimeUnit.MILLISECONDS, msg -> {
        });
        daemon.start();
        Thread.sleep(300);
        assertEquals(0, stub.count(MessageType.HEARTBEAT_REQUEST.code()));
    }
}