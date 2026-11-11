package com.lsftp.server.web;

import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.ResumeQueryRequest;
import com.lsftp.common.dto.ResumeQueryResponse;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Resume (断点续传, design doc §3.4/§3.5): upload INIT returns the received offset of a matching
 * ACTIVE task, RESUME_QUERY reports it, and download honours chunk-aligned offsets.
 */
class ResumeIntegrationTest extends AbstractFrameIntegrationTest {

    @Test
    void uploadResumeContinuesFromReceivedOffset() throws Exception {
        TestSession session = newSession("resume_user");
        byte[] data = randomBytes(300 * 1024);
        String sha = Hashing.sha256Hex(data);

        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("resume.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        sendChunks(session, init.uploadId(), Arrays.copyOf(data, 2 * CHUNK), 0);

        // interrupted: re-INIT with the same tuple must return the same task at 128 KiB
        UploadInitResponse again = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("resume.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        assertThat(again.uploadId()).isEqualTo(init.uploadId());
        assertThat(again.receivedOffset()).isEqualTo(2L * CHUNK);

        ResumeQueryResponse resume = control(session, MessageType.RESUME_QUERY,
                new ResumeQueryRequest("resume.bin", data.length, sha),
                MessageType.RESUME_RESPONSE, ResumeQueryResponse.class);
        assertThat(resume.found()).isTrue();
        assertThat(resume.uploadId()).isEqualTo(init.uploadId());
        assertThat(resume.receivedOffset()).isEqualTo(2L * CHUNK);

        sendChunks(session, again.uploadId(), data, again.receivedOffset());
        UploadCompleteResponse done = control(session, MessageType.UPLOAD_COMPLETE,
                new com.lsftp.common.dto.UploadCompleteRequest(again.uploadId()),
                MessageType.UPLOAD_COMPLETE_RESPONSE, UploadCompleteResponse.class);
        assertThat(done.sha256()).isEqualTo(sha);
        assertThat(download(session, done.fileId(), 0)).isEqualTo(data);
    }

    @Test
    void resumeQueryForUnknownFileReturnsNotFound() throws Exception {
        TestSession session = newSession("resume_ghost");
        ResumeQueryResponse resume = control(session, MessageType.RESUME_QUERY,
                new ResumeQueryRequest("ghost.bin", 1234, Hashing.sha256Hex(new byte[1234])),
                MessageType.RESUME_RESPONSE, ResumeQueryResponse.class);
        assertThat(resume.found()).isFalse();
        assertThat(resume.uploadId()).isNull();
        assertThat(resume.receivedOffset()).isZero();
    }

    @Test
    void downloadResumeOffsetConcatenatesToIdenticalBytes() throws Exception {
        TestSession session = newSession("dl_resume");
        byte[] data = randomBytes(200 * 1024);
        UploadCompleteResponse done = uploadFully(session, "split.bin", data);

        byte[] full = download(session, done.fileId(), 0);
        var tailResult = frame(session, MessageType.FILE_REQUEST, new FileRequest(done.fileId(), CHUNK));
        assertThat(tailResult.getResponse().getStatus()).isEqualTo(200);
        assertThat(tailResult.getResponse().getHeader(Protocol.H_TYPE))
                .isEqualTo(MessageType.FILE_CONTENT.code());
        assertThat(tailResult.getResponse().getContentLength()).isEqualTo(data.length - CHUNK);
        assertThat(tailResult.getResponse().getHeader(Protocol.H_FILE_SIZE))
                .isEqualTo(Long.toString(data.length));
        byte[] tail = tailResult.getResponse().getContentAsByteArray();

        assertThat(tail).isEqualTo(Arrays.copyOfRange(data, CHUNK, data.length));
        byte[] joined = new byte[data.length];
        System.arraycopy(full, 0, joined, 0, CHUNK);
        System.arraycopy(tail, 0, joined, CHUNK, tail.length);
        assertThat(joined).isEqualTo(data);
        assertThat(Hashing.sha256Hex(joined))
                .isEqualTo(tailResult.getResponse().getHeader(Protocol.H_FILE_SHA256));
    }

    @Test
    void completedTaskIsNotResumable() throws Exception {
        TestSession session = newSession("done_user");
        byte[] data = randomBytes(5000);
        String sha = Hashing.sha256Hex(data);
        uploadFully(session, "finished.bin", data);

        ResumeQueryResponse resume = control(session, MessageType.RESUME_QUERY,
                new ResumeQueryRequest("finished.bin", data.length, sha),
                MessageType.RESUME_RESPONSE, ResumeQueryResponse.class);
        assertThat(resume.found()).isFalse();

        UploadInitResponse fresh = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("finished.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        assertThat(fresh.receivedOffset()).isZero();
    }
}