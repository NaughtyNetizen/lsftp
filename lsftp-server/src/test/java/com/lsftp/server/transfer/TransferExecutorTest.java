package com.lsftp.server.transfer;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.exception.LsftpException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Bounded transfer pool (design doc §6.3): core/max/queue from configuration, AbortPolicy,
 * rejection surfaces as 4291 RATE_LIMITED, business exceptions keep their error code and
 * unexpected exceptions never leak internal details.
 */
class TransferExecutorTest {

    private TransferExecutor executor;

    @AfterEach
    void tearDown() {
        if (executor != null) {
            executor.shutdown();
        }
    }

    @Test
    void callReturnsResult() throws Exception {
        executor = new TransferExecutor(2, 2, 4);
        assertThat(executor.call(() -> 42)).isEqualTo(42);
    }

    @Test
    void rejectedSubmissionThrowsRateLimited() throws Exception {
        executor = new TransferExecutor(1, 1, 1);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Future<String> running = executor.submit(() -> {
            started.countDown();
            release.await();
            return "done";
        });
        assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
        Future<String> queued = executor.submit(() -> "queued"); // fills the single queue slot

        assertThatThrownBy(() -> executor.submit(() -> "rejected"))
                .isInstanceOf(LsftpException.class)
                .extracting(e -> ((LsftpException) e).getErrorCode())
                .isEqualTo(ErrorCode.RATE_LIMITED);

        release.countDown();
        assertThat(running.get(5, TimeUnit.SECONDS)).isEqualTo("done");
        assertThat(queued.get(5, TimeUnit.SECONDS)).isEqualTo("queued");
    }

    @Test
    void lsftpExceptionKeepsItsErrorCode() {
        executor = new TransferExecutor(1, 1, 2);
        assertThatThrownBy(() -> executor.call(() -> {
            throw new LsftpException(ErrorCode.FORBIDDEN, "not yours");
        }))
                .isInstanceOf(LsftpException.class)
                .extracting(e -> ((LsftpException) e).getErrorCode())
                .isEqualTo(ErrorCode.FORBIDDEN);
    }

    @Test
    void unexpectedExceptionBecomesInternalWithoutDetails() {
        executor = new TransferExecutor(1, 1, 2);
        assertThatThrownBy(() -> executor.call(() -> {
            throw new IllegalStateException("secret stack detail");
        }))
                .isInstanceOf(LsftpException.class)
                .satisfies(e -> {
                    LsftpException le = (LsftpException) e;
                    assertThat(le.getErrorCode()).isEqualTo(ErrorCode.INTERNAL);
                    assertThat(le.getMessage()).doesNotContain("secret stack detail");
                });
    }
}