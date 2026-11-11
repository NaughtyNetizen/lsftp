package com.lsftp.client.cli;

import com.lsftp.client.net.HeartbeatDaemon;
import com.lsftp.client.net.LsftpClient;
import com.lsftp.client.net.LsftpServerException;
import com.lsftp.client.transfer.TransferManager;
import com.lsftp.client.transfer.TransferTask;
import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.FileEntry;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.protocol.Protocol;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * LSFTP 命令行客户端（REPL）。
 *
 * <p>上传/下载提交到 {@link TransferManager} 异步执行，REPL 不阻塞；{@code tasks} 查看进度，
 * {@code resume} 重提失败任务。登录后启动 {@link HeartbeatDaemon}（课程 PDF p36：长连接由守护线程
 * 维护直至手动关闭），logout / exit 时停止心跳、关闭线程池并注销。</p>
 *
 * <p>所有异常只打印 ErrorFrame 的 code + message（或本地错误消息），不打印堆栈。</p>
 */
public final class Main {

    private static final String PROMPT = "lsftp> ";

    private Main() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.getenv(), System.in, System.out));
    }

    /** 可测试入口：注入环境变量、输入与输出流。返回进程退出码。 */
    public static int run(String[] args, Map<String, String> env, InputStream in, PrintStream out) {
        CliOptions options;
        try {
            options = CliOptions.parse(args, env);
        } catch (IllegalArgumentException e) {
            out.println("error: " + e.getMessage());
            out.println("usage: lsftp --server <url> [--keystore <p12> --keystore-password <pw>]"
                    + " [--truststore <p12> --truststore-password <pw>]");
            return 2;
        }

        LsftpClient client;
        try {
            if (options.isTls()) {
                if (options.keystore() == null || options.truststore() == null) {
                    out.println("error: https requires --keystore <p12> and --truststore <p12> (mTLS);"
                            + " plain HTTP is only for local test stubs");
                    return 2;
                }
                client = new LsftpClient(options.server(), options.keystore(), options.keystorePassword(),
                        options.truststore(), options.truststorePassword());
            } else {
                out.println("[lsftp] warning: plain HTTP is for local test stubs only; production uses https + mTLS");
                client = new LsftpClient(options.server());
            }
        } catch (IOException | RuntimeException e) {
            out.println("error: cannot initialise client: " + e.getMessage());
            return 2;
        }

        TransferManager transfers = new TransferManager(client);
        HeartbeatDaemon heartbeat = new HeartbeatDaemon(client, Protocol.HEARTBEAT_INTERVAL_SECONDS,
                TimeUnit.SECONDS, out::println);
        out.println("LSFTP client (protocol v" + Protocol.VERSION + ") - server " + options.server());
        out.println("type 'help' for commands");
        int status = 0;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            repl(client, transfers, heartbeat, reader, out);
        } catch (IOException e) {
            out.println("error: " + e.getMessage());
            status = 1;
        } finally {
            // exit 顺序：停心跳 → 等在途传输收尾并关线程池 → 注销（吊销 Token）→ 释放连接池。
            // 必须先等传输结束再 logout，否则在途帧会因 Token 失效而失败（PDF p36：维护至手动关闭）。
            heartbeat.stop();
            transfers.close();
            if (client.token() != null) {
                try {
                    client.logout();
                } catch (IOException e) {
                    out.println("[lsftp] logout failed: " + e.getMessage());
                }
            }
            client.close();
            out.println("bye");
        }
        return status;
    }

    private static void repl(LsftpClient client, TransferManager transfers, HeartbeatDaemon heartbeat,
                             BufferedReader reader, PrintStream out) throws IOException {
        while (true) {
            out.print(PROMPT);
            out.flush();
            String line = reader.readLine();
            if (line == null) {
                out.println();
                return; // EOF 等同 exit
            }
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            List<String> tokens = tokenize(line);
            String command = tokens.get(0).toLowerCase();
            if (command.equals("exit") || command.equals("quit")) {
                return;
            }
            try {
                dispatch(command, tokens, client, transfers, heartbeat, out);
            } catch (LsftpServerException e) {
                out.println("ERROR " + e.code() + ": " + e.getMessage());
            } catch (IOException | RuntimeException e) {
                // 只打印消息，不堆栈刷屏
                String message = e.getMessage();
                out.println("error: " + (message == null || message.isBlank()
                        ? e.getClass().getSimpleName() : message));
            }
        }
    }

    private static void dispatch(String command, List<String> tokens, LsftpClient client,
                                 TransferManager transfers, HeartbeatDaemon heartbeat, PrintStream out)
            throws IOException {
        switch (command) {
            case "help" -> printHelp(out);
            case "register" -> {
                requireArgs(tokens, 3, "register <user> <pass>");
                out.println("registered " + client.register(tokens.get(1), tokens.get(2)).username());
            }
            case "login" -> {
                requireArgs(tokens, 3, "login <user> <pass>");
                LoginResponse login = client.login(tokens.get(1), tokens.get(2));
                out.println("logged in as " + tokens.get(1) + " (role=" + login.role()
                        + ", token expires in " + login.expiresInSeconds() + "s)");
                heartbeat.start();
            }
            case "logout" -> {
                requireSession(client);
                heartbeat.stop();
                client.logout();
                out.println("logged out");
            }
            case "ls" -> {
                requireSession(client);
                printCatalog(client.catalog(), out);
            }
            case "upload" -> {
                requireSession(client);
                requireArgs(tokens, 2, "upload <local-path>");
                Path file = Path.of(tokens.get(1));
                String id = transfers.submitUpload(file);
                out.println("upload task " + id + " (" + file.getFileName() + ")");
            }
            case "download" -> {
                requireSession(client);
                requireArgs(tokens, 2, "download <fileId> [dest-dir]");
                Path dir = tokens.size() >= 3 ? Path.of(tokens.get(2)) : Path.of(".");
                String id = transfers.submitDownload(tokens.get(1), dir);
                out.println("download task " + id + " (" + tokens.get(1) + " -> " + dir.toAbsolutePath() + ")");
            }
            case "resume" -> {
                requireSession(client);
                requireArgs(tokens, 2, "resume <taskId>");
                out.println("resumed task " + transfers.resume(tokens.get(1)));
            }
            case "tasks" -> printTasks(transfers.tasks(), out);
            case "delete" -> {
                requireSession(client);
                requireArgs(tokens, 2, "delete <fileId>");
                out.println("deleted " + client.delete(tokens.get(1)).fileId());
            }
            default -> out.println("unknown command: " + command + " (type 'help')");
        }
    }

    // ------------------------------------------------------------------
    // 输出
    // ------------------------------------------------------------------

    private static void printHelp(PrintStream out) {
        out.println("""
                commands:
                  register <user> <pass>        create an account
                  login <user> <pass>           authenticate and start the heartbeat daemon
                  ls                            list remote files
                  upload <local-path>           submit an upload task (async, resumable)
                  download <fileId> [dest-dir]  submit a download task (async, resumable)
                  resume <taskId>               re-submit a FAILED task from the last offset
                  tasks                         show the transfer task table
                  delete <fileId>               delete a remote file
                  logout                        stop the heartbeat and revoke the token
                  help                          show this help
                  exit                          stop heartbeat, close pools, logout and quit""");
    }

    private static void printCatalog(CatalogResponse catalog, PrintStream out) {
        List<FileEntry> files = catalog.files();
        if (files == null || files.isEmpty()) {
            out.println("(no files)");
            return;
        }
        out.println(String.format("%-36s  %-24s  %12s  %-16s  %s",
                "FILE ID", "FILENAME", "SIZE", "SHA-256", "CREATED"));
        for (FileEntry f : files) {
            out.println(String.format("%-36s  %-24s  %12d  %-16s  %s",
                    f.fileId(), truncate(f.filename(), 24), f.size(),
                    f.sha256() == null ? "" : truncate(f.sha256(), 16),
                    f.createdAt() == null ? "" : f.createdAt()));
        }
    }

    private static void printTasks(List<TransferTask> tasks, PrintStream out) {
        if (tasks.isEmpty()) {
            out.println("(no tasks)");
            return;
        }
        out.println(String.format("%-36s  %-24s  %-9s  %8s  %-9s",
                "ID", "FILENAME", "DIRECTION", "PROGRESS", "STATUS"));
        for (TransferTask t : tasks) {
            out.println(String.format("%-36s  %-24s  %-9s  %7d%%  %-9s",
                    t.id(), truncate(t.filename(), 24), t.direction(), t.progressPercent(), t.status()));
            if (t.error() != null) {
                out.println("    error: " + t.error());
            }
        }
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return "";
        }
        // 仅用 ASCII，避免 Windows 控制台（GBK）出现乱码
        return value.length() <= max ? value : value.substring(0, Math.max(1, max - 3)) + "...";
    }

    // ------------------------------------------------------------------
    // 参数校验与分词
    // ------------------------------------------------------------------

    private static void requireArgs(List<String> tokens, int count, String usage) {
        if (tokens.size() < count) {
            throw new IllegalArgumentException("usage: " + usage);
        }
    }

    private static void requireSession(LsftpClient client) {
        if (client.token() == null) {
            throw new IllegalArgumentException("not logged in (use: login <user> <pass>)");
        }
    }

    /** 按空白分词，支持双引号包裹带空格的路径。 */
    static List<String> tokenize(String line) {
        List<String> tokens = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        boolean started = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                quoted = !quoted;
                started = true;
            } else if (!quoted && Character.isWhitespace(c)) {
                if (started) {
                    tokens.add(current.toString());
                    current.setLength(0);
                    started = false;
                }
            } else {
                current.append(c);
                started = true;
            }
        }
        if (started) {
            tokens.add(current.toString());
        }
        return tokens;
    }
}