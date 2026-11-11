package com.lsftp.client.net;

import com.lsftp.common.protocol.Protocol;

import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * 心跳守护线程。
 *
 * <p>课程 PDF p36 硬性要求：长连接必须由守护进程维护，直至用户手动关闭。因此本类在 login 之后启动，
 * 每 {@link Protocol#HEARTBEAT_INTERVAL_SECONDS} 秒通过<b>同一个共享 HttpClient</b> 发送 HEARTBEAT，
 * 保持连接池中的持久连接不被服务端 keepAliveTimeout 回收；只有 logout / exit 调用 {@link #stop()} 才结束。
 * 禁止一次请求即关闭连接。</p>
 *
 * <p>心跳失败只告警（warning sink），绝不抛异常终止调度，也不让客户端崩溃。</p>
 */
public final class HeartbeatDaemon implements AutoCloseable {

    private final LsftpClient client;
    private final long intervalMillis;
    private final Consumer<String> warningSink;
    private final AtomicLong failures = new AtomicLong();
    private volatile ScheduledExecutorService scheduler;
    private volatile ScheduledFuture<?> future;

    /** 生产用：协议规定的 15s 间隔，告警打到 stderr。 */
    public HeartbeatDaemon(LsftpClient client) {
        this(client, Protocol.HEARTBEAT_INTERVAL_SECONDS, TimeUnit.SECONDS, System.err::println);
    }

    /** 可注入间隔与告警出口（测试用短间隔）。 */
    public HeartbeatDaemon(LsftpClient client, long interval, TimeUnit unit, Consumer<String> warningSink) {
        if (interval <= 0) {
            throw new IllegalArgumentException("heartbeat interval must be positive");
        }
        this.client = client;
        this.intervalMillis = unit.toMillis(interval);
        this.warningSink = warningSink;
    }

    public Duration interval() {
        return Duration.ofMillis(intervalMillis);
    }

    public boolean isRunning() {
        ScheduledFuture<?> f = future;
        return f != null && !f.isCancelled() && !f.isDone();
    }

    public long failureCount() {
        return failures.get();
    }

    public synchronized void start() {
        if (isRunning()) {
            return;
        }
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "lsftp-heartbeat");
            t.setDaemon(true); // 守护线程：不阻止 JVM 退出，但会一直维护连接直到手动 stop
            return t;
        });
        future = scheduler.scheduleAtFixedRate(this::beat, intervalMillis, intervalMillis, TimeUnit.MILLISECONDS);
    }

    public synchronized void stop() {
        ScheduledFuture<?> f = future;
        future = null;
        if (f != null) {
            f.cancel(false);
        }
        ScheduledExecutorService s = scheduler;
        scheduler = null;
        if (s != null) {
            s.shutdownNow();
            try {
                // 等待守护线程真正退出，logout/exit 后不残留心跳线程
                s.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void beat() {
        if (client.token() == null) {
            return; // 无会话（已 logout）时不发心跳
        }
        try {
            client.heartbeat();
        } catch (Exception e) {
            failures.incrementAndGet();
            String detail = e instanceof LsftpServerException se
                    ? "error " + se.code() + ": " + se.getMessage()
                    : String.valueOf(e.getMessage());
            warningSink.accept("[lsftp] heartbeat failed: " + detail);
        }
    }

    @Override
    public void close() {
        stop();
    }
}