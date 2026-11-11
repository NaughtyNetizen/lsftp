package com.lsftp.server.transfer;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.domain.Role;
import com.lsftp.server.exception.LsftpException;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Per-user byte token bucket (design doc §6.3 bandwidth control): USER 1x rate, VIP 10x rate,
 * ADMIN unlimited. Blocking acquire must visibly slow transfers down at small rates.
 */
class BandwidthLimiterTest {

    /** Small rate so the refill delay is measurable but the test stays fast. */
    private static final long USER_RATE = 100_000L;
    private static final long VIP_RATE = 1_000_000L;

    private final BandwidthLimiter limiter = new BandwidthLimiter(USER_RATE, VIP_RATE);

    @Test
    void firstBurstUpToCapacityIsImmediate() {
        long start = System.nanoTime();
        limiter.acquire(1L, Role.USER, USER_RATE);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(elapsedMs).isLessThan(300);
    }

    @Test
    void secondBurstWaitsForRefillAtUserRate() {
        limiter.acquire(1L, Role.USER, USER_RATE); // drains the 1-second bucket
        long start = System.nanoTime();
        limiter.acquire(1L, Role.USER, USER_RATE); // must wait ~1s for refill
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(elapsedMs).isGreaterThanOrEqualTo(800);
        assertThat(elapsedMs).isLessThan(3_000);
    }

    @Test
    void vipBucketIsTenTimesLargerThanUserBucket() {
        long start = System.nanoTime();
        limiter.acquire(2L, Role.VIP, VIP_RATE); // full VIP capacity, immediate
        long vipMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(vipMs).isLessThan(300);

        limiter.acquire(3L, Role.USER, USER_RATE); // drain USER bucket
        start = System.nanoTime();
        limiter.acquire(3L, Role.USER, USER_RATE / 2); // needs ~0.5s refill
        long userMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(userMs).isGreaterThanOrEqualTo(350);
    }

    @Test
    void adminIsNotLimited() {
        long start = System.nanoTime();
        limiter.acquire(4L, Role.ADMIN, 512L * 1024 * 1024);
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(elapsedMs).isLessThan(300);
    }

    @Test
    void bucketsAreIndependentPerUser() {
        limiter.acquire(10L, Role.USER, USER_RATE);
        long start = System.nanoTime();
        limiter.acquire(11L, Role.USER, USER_RATE); // other user: bucket still full
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertThat(elapsedMs).isLessThan(300);
    }

    @Test
    void interruptWhileWaitingThrowsInternal() throws Exception {
        BandwidthLimiter tiny = new BandwidthLimiter(1_000L, 1_000L);
        tiny.acquire(20L, Role.USER, 1_000L); // drain
        AtomicReference<Throwable> thrown = new AtomicReference<>();
        Thread worker = new Thread(() -> {
            try {
                tiny.acquire(20L, Role.USER, 10_000_000L); // would wait ~10000s
            } catch (Throwable t) {
                thrown.set(t);
            }
        });
        worker.start();
        Thread.sleep(150);
        worker.interrupt();
        worker.join(5_000);
        assertThat(worker.isAlive()).isFalse();
        assertThat(thrown.get()).isInstanceOf(LsftpException.class);
        assertThat(((LsftpException) thrown.get()).getErrorCode()).isEqualTo(ErrorCode.INTERNAL);
    }
}