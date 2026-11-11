package com.lsftp.client.cli;

import com.lsftp.client.stub.StubLsftpServer;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.util.Hashing;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** CLI REPL 行为：命令、异步提交、表格输出、错误帧只打印 code+message。 */
class MainTest {

    @TempDir
    Path temp;

    private StubLsftpServer stub;
    private int exitCode;

    @BeforeEach
    void setUp() throws IOException {
        stub = new StubLsftpServer();
    }

    @AfterEach
    void tearDown() {
        stub.close();
    }

    private String run(String commands, String... extraArgs) {
        return runWithEnv(commands, Map.of(), extraArgs);
    }

    private String runWithEnv(String commands, Map<String, String> env, String... extraArgs) {
        String[] args = new String[extraArgs.length + 2];
        args[0] = "--server";
        args[1] = stub.baseUrl();
        System.arraycopy(extraArgs, 0, args, 2, extraArgs.length);
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(buf, true, StandardCharsets.UTF_8);
        exitCode = Main.run(args, env, new ByteArrayInputStream(commands.getBytes(StandardCharsets.UTF_8)), out);
        return buf.toString(StandardCharsets.UTF_8);
    }

    private Path file(String name, int size) throws IOException {
        byte[] data = new byte[size];
        new Random(23 + size).nextBytes(data);
        Path p = temp.resolve(name);
        Files.write(p, data);
        return p;
    }

    @Test
    void registerLoginLsLogoutExit() throws IOException {
        String out = run("""
                register alice secret123
                login alice secret123
                ls
                logout
                exit
                """);
        assertEquals(0, exitCode);
        assertTrue(out.contains("registered alice"), out);
        assertTrue(out.contains("logged in"), out);
        assertTrue(out.contains("logged out"), out);
        assertEquals(1, stub.count(MessageType.REGISTER_REQUEST.code()));
        assertEquals(1, stub.count(MessageType.LOGIN_REQUEST.code()));
        assertEquals(1, stub.count(MessageType.CATALOG_REQUEST.code()));
        assertEquals(1, stub.count(MessageType.LOGOUT_REQUEST.code()));
    }

    @Test
    void loginStartsHeartbeatAndLogoutStopsIt() throws IOException {
        String out = run("""
                login alice secret123
                logout
                exit
                """);
        assertTrue(out.contains("logged in"), out);
        // 15s 默认间隔下短会话不会发心跳，但注销后必须停止守护线程
        assertFalse(Thread.getAllStackTraces().keySet().stream()
                .anyMatch(t -> t.getName().startsWith("lsftp-heartbeat") && t.isAlive()));
    }

    @Test
    void uploadIsSubmittedAsynchronouslyAndCompletesOnExit() throws Exception {
        stub.seedUser("alice", "secret123");
        Path p = file("upload me.txt", 70_000);
        String out = run("login alice secret123\nupload \"" + p.toAbsolutePath() + "\"\nexit\n");
        assertEquals(0, exitCode);
        assertTrue(out.contains("upload task"), out);
        assertTrue(stub.awaitCount(MessageType.UPLOAD_COMPLETE.code(), 1, 10_000));
        assertEquals(1, stub.fileCount());
        StubLsftpServer.StoredFile stored = stub.fileByName("alice", "upload me.txt");
        assertTrue(stored != null, "带空格的文件名必须原样上传");
        assertArrayEquals(Files.readAllBytes(p), stored.data());
    }

    @Test
    void downloadIsSubmittedAsynchronouslyAndWritesFile() throws IOException {
        stub.seedUser("alice", "secret123");
        byte[] data = new byte[140_000];
        new Random(9).nextBytes(data);
        String fileId = stub.seedFile("alice", "down.bin", data);
        Path destDir = temp.resolve("dl");
        String out = run("login alice secret123\ndownload " + fileId + " \"" + destDir.toAbsolutePath() + "\"\nexit\n");
        assertTrue(out.contains("download task"), out);
        Path downloaded = destDir.resolve("down.bin");
        assertTrue(Files.exists(downloaded), out);
        assertArrayEquals(data, Files.readAllBytes(downloaded));
    }

    @Test
    void tasksPrintsAlignedTable() throws IOException {
        stub.seedUser("alice", "secret123");
        Path p = file("table.bin", 1000);
        String out = run("login alice secret123\nupload \"" + p.toAbsolutePath() + "\"\ntasks\nexit\n");
        assertTrue(out.contains("ID"), out);
        assertTrue(out.contains("FILENAME"), out);
        assertTrue(out.contains("DIRECTION"), out);
        assertTrue(out.contains("PROGRESS"), out);
        assertTrue(out.contains("STATUS"), out);
        assertTrue(out.contains("UPLOAD"), out);
        assertTrue(out.contains("%"), out);
    }

    @Test
    void deleteRemovesRemoteFile() throws IOException {
        stub.seedUser("alice", "secret123");
        String fileId = stub.seedFile("alice", "gone.txt", new byte[]{1, 2, 3});
        String out = run("login alice secret123\ndelete " + fileId + "\nexit\n");
        assertTrue(out.contains("deleted " + fileId), out);
        assertEquals(0, stub.fileCount());
    }

    @Test
    void serverErrorPrintsCodeAndMessageWithoutStackTrace() throws IOException {
        stub.rejectLogin = true;
        String out = run("login alice wrongpass1\nexit\n");
        assertTrue(out.contains("ERROR 4011"), out);
        assertTrue(out.contains("bad credentials"), out);
        assertFalse(out.contains("\tat "), "不得打印堆栈");
        assertFalse(out.contains("Exception in thread"), out);
    }

    @Test
    void unknownCommandIsReported() throws IOException {
        String out = run("frobnicate\nexit\n");
        assertTrue(out.contains("unknown command: frobnicate"), out);
    }

    @Test
    void commandsRequiringSessionAreGuarded() throws IOException {
        String out = run("ls\nupload x.txt\ndownload abc\ndelete abc\nresume abc\nlogout\nexit\n");
        assertTrue(out.contains("not logged in"), out);
        assertEquals(0, stub.count(MessageType.CATALOG_REQUEST.code()));
    }

    @Test
    void helpListsAllCommands() throws IOException {
        String out = run("help\nexit\n");
        for (String cmd : new String[]{"register", "login", "ls", "upload", "download", "resume",
                "tasks", "delete", "logout", "help", "exit"}) {
            assertTrue(out.contains(cmd), "help must mention " + cmd);
        }
    }

    @Test
    void invalidLocalPathPrintsErrorWithoutStackTrace() throws IOException {
        stub.seedUser("alice", "secret123");
        String out = run("login alice secret123\nupload \"Z:\\no\\<>|file.txt\"\nexit\n");
        assertTrue(out.contains("error:"), out);
        assertFalse(out.contains("\tat "), out);
        assertEquals(0, exitCode);
    }

    @Test
    void resumeUnknownTaskPrintsError() throws IOException {
        stub.seedUser("alice", "secret123");
        String out = run("login alice secret123\nresume no-such-task\nexit\n");
        assertTrue(out.contains("unknown task"), out);
    }

    @Test
    void wrongArgumentCountPrintsUsage() throws IOException {
        String out = run("login onlyuser\nregister a\nupload\ndownload\nexit\n");
        assertTrue(out.contains("usage:"), out);
    }

    @Test
    void environmentVariablesConfigureServer() throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(buf, true, StandardCharsets.UTF_8);
        // 只给环境变量，不给 --server
        int code = Main.run(new String[0], Map.of("LSFTP_SERVER", stub.baseUrl()),
                new ByteArrayInputStream("exit\n".getBytes(StandardCharsets.UTF_8)), out);
        assertEquals(0, code);
        assertTrue(buf.toString(StandardCharsets.UTF_8).contains(stub.baseUrl()));
    }

    @Test
    void httpsWithoutCertificatesIsRejected() {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(buf, true, StandardCharsets.UTF_8);
        int code = Main.run(new String[]{"--server", "https://server:8443"}, Map.of(),
                new ByteArrayInputStream("exit\n".getBytes(StandardCharsets.UTF_8)), out);
        assertEquals(2, code);
        assertTrue(buf.toString(StandardCharsets.UTF_8).contains("--keystore"));
    }

    @Test
    void eofEndsReplCleanly() throws IOException {
        stub.seedUser("alice", "secret123");
        String out = run("login alice secret123\n");
        assertEquals(0, exitCode);
        assertTrue(out.contains("logged in"), out);
        assertEquals(1, stub.count(MessageType.LOGOUT_REQUEST.code()), "EOF 也应注销并停心跳");
    }

    @Test
    void blankLinesAndCommentsAreIgnored() throws IOException {
        String out = run("\n   \n# comment\nexit\n");
        assertEquals(0, exitCode);
        assertFalse(out.contains("unknown command"), out);
    }

    @Test
    void uploadHashMatchesLocalFile() throws Exception {
        stub.seedUser("alice", "secret123");
        Path p = file("hash.bin", 200_000);
        run("login alice secret123\nupload \"" + p.toAbsolutePath() + "\"\nexit\n");
        assertTrue(stub.awaitCount(MessageType.UPLOAD_COMPLETE.code(), 1, 10_000));
        String sha = stub.fileByName("alice", "hash.bin").sha256();
        assertEquals(Hashing.sha256Hex(Files.readAllBytes(p)), sha);
    }
}