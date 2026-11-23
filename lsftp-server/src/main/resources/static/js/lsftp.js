/*
 * LSFTP Web UI 协议客户端（设计文档 §7.4）。
 *
 * 所有业务请求走同一帧端点 POST /lsftp/v1/frame，报头与 Java CLI 完全一致：
 *   LSFTP-Version / LSFTP-Type / LSFTP-Timestamp / LSFTP-Seq / LSFTP-Token。
 * 会话令牌与 Seq 存 sessionStorage（自定义报头天然免疫 CSRF）。
 * 帧发送通过串行队列保证 Seq 严格单调到达（等价于 CLI 的 dispatchLock）；
 * 下载响应体在队列外流式读取，不阻塞其它帧。
 */
window.LSFTP = (function () {
    'use strict';

    const CHUNK = 65536; // 64 KiB，协议常量
    const ENDPOINT = '/lsftp/v1/frame';
    const T = {
        REGISTER_REQUEST: '00', REGISTER_RESPONSE: '01',
        LOGIN_REQUEST: '11', LOGIN_RESPONSE: '12',
        LOGOUT_REQUEST: '13', LOGOUT_RESPONSE: '14',
        CATALOG_REQUEST: '21', CATALOG_RESPONSE: '22',
        FILE_REQUEST: '31', FILE_CONTENT: '33',
        UPLOAD_INIT: '34', UPLOAD_CHUNK: '35', UPLOAD_COMPLETE: '36',
        RESUME_QUERY: '37', DELETE_REQUEST: '38', DELETE_RESPONSE: '39',
        HEARTBEAT_REQUEST: '40', HEARTBEAT_RESPONSE: '41',
        UPLOAD_INIT_RESPONSE: '42', UPLOAD_CHUNK_RESPONSE: '43',
        UPLOAD_COMPLETE_RESPONSE: '44', RESUME_RESPONSE: '45',
        ERROR: '7F'
    };

    // ---------------- 会话 ----------------

    const store = sessionStorage;

    function token() { return store.getItem('lsftp.token'); }
    function role() { return store.getItem('lsftp.role') || ''; }
    function username() { return store.getItem('lsftp.username') || ''; }

    function setSession(login, name) {
        store.setItem('lsftp.token', login.token);
        store.setItem('lsftp.seq', '0');
        store.setItem('lsftp.role', login.role);
        store.setItem('lsftp.username', name);
    }

    function clearSession() {
        ['lsftp.token', 'lsftp.seq', 'lsftp.role', 'lsftp.username'].forEach(k => store.removeItem(k));
    }

    function requireSession() {
        if (!token()) {
            location.replace('/login');
            throw new Error('未登录');
        }
    }

    class FrameError extends Error {
        constructor(code, message) {
            super(message);
            this.code = code;
        }
    }

    // ---------------- 帧串行队列（Seq 单调到达） ----------------

    let chain = Promise.resolve();

    function enqueue(fn) {
        const run = chain.then(fn, fn);
        chain = run.then(() => undefined, () => undefined);
        return run;
    }

    function baseHeaders(type, anonymous) {
        const headers = {
            'LSFTP-Version': '1',
            'LSFTP-Type': type,
            'LSFTP-Timestamp': String(Date.now())
        };
        if (!anonymous && token()) {
            const seq = Number(store.getItem('lsftp.seq') || '0') + 1;
            store.setItem('lsftp.seq', String(seq));
            headers['LSFTP-Token'] = token();
            headers['LSFTP-Seq'] = String(seq);
        }
        return headers;
    }

    async function checkResponse(resp, expected) {
        const type = resp.headers.get('LSFTP-Type');
        if (!resp.ok || type === T.ERROR) {
            let frame = null;
            try { frame = await resp.json(); } catch (e) { /* 非 JSON 错误体 */ }
            const code = frame && frame.code ? frame.code : 5001;
            const message = frame && frame.message ? frame.message : ('HTTP ' + resp.status);
            if (code === 4011) {
                clearSession();
                if (!location.pathname.startsWith('/login')) location.replace('/login');
            }
            throw new FrameError(code, message);
        }
        if (expected && type !== expected) {
            throw new FrameError(5001, '意外的响应类型 ' + type);
        }
        return resp;
    }

    function sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    /**
     * 带退避重试的 fetch。
     *
     * - 429（4291 令牌桶）：服务端没有处理这一帧（Seq/偏移都未推进），可安全重发；
     * - 网络层异常（TypeError: Failed to fetch，常见于切后台、端口代理断流）：
     *   退避后重试若干次，避免一次抖动就让整个传输失败。
     */
    async function fetchRetry(url, options, attempts) {
        const max = attempts || 8;
        let wait = 200;
        for (let i = 0; ; i++) {
            let resp;
            try {
                resp = await fetch(url, options);
            } catch (e) {
                if (i >= 3) throw e;
                await sleep(wait);
                wait = Math.min(wait * 2, 2000);
                continue;
            }
            if (resp.status !== 429 || i >= max) return resp;
            try { await resp.arrayBuffer(); } catch (e) { /* 丢弃响应体 */ }
            await sleep(wait);
            wait = Math.min(Math.round(wait * 1.8), 2000);
        }
    }

    /** 控制帧：sendFrame(type, dto) 自动携带 Version/Type/Seq/Timestamp/Token 报头。 */
    async function sendFrame(type, dto, expected, anonymous) {
        return enqueue(async () => {
            const resp = await fetchRetry(ENDPOINT, {
                method: 'POST',
                headers: Object.assign(baseHeaders(type, anonymous), { 'Content-Type': 'application/json' }),
                body: JSON.stringify(dto || {})
            });
            await checkResponse(resp, expected);
            return resp.json();
        });
    }

    /** 数据帧（上传分块）：octet-stream + Upload-Id / Offset / Chunk-Sha256 报头。 */
    async function sendChunk(uploadId, offset, chunkBytes, chunkSha) {
        return enqueue(async () => {
            const headers = Object.assign(baseHeaders(T.UPLOAD_CHUNK, false), {
                'Content-Type': 'application/octet-stream',
                'LSFTP-Upload-Id': uploadId,
                'LSFTP-Offset': String(offset),
                'LSFTP-Chunk-Sha256': chunkSha
            });
            const resp = await fetchRetry(ENDPOINT, { method: 'POST', headers, body: chunkBytes });
            await checkResponse(resp, T.UPLOAD_CHUNK_RESPONSE);
            return resp.json();
        });
    }

    /** 下载帧：队列只持有到响应头为止，body 在队列外流式读取。 */
    async function openStream(type, dto) {
        return enqueue(async () => {
            const resp = await fetchRetry(ENDPOINT, {
                method: 'POST',
                headers: Object.assign(baseHeaders(type, false), { 'Content-Type': 'application/json' }),
                body: JSON.stringify(dto || {})
            });
            await checkResponse(resp, T.FILE_CONTENT);
            return resp;
        });
    }

    // ---------------- SHA-256（WebCrypto，HTTPS / localhost 可用） ----------------

    async function sha256Hex(buffer) {
        if (!window.crypto || !crypto.subtle) {
            throw new Error('当前环境不支持 WebCrypto，请通过 HTTPS 或 localhost 访问');
        }
        const digest = await crypto.subtle.digest('SHA-256', buffer);
        return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    // ---------------- 增量 SHA-256（大文件流式摘要） ----------------
    // 浏览器单个 ArrayBuffer 有上限（Chrome 约 2 GiB，且要求连续内存），
    // 整文件 arrayBuffer() 会让大文件在“算整文件摘要”这一步就失败
    // （典型报错：NotReadableError ... permission problems / Array buffer allocation failed）。
    // 这里用纯 JS 增量实现 + 4 MiB 分片读取，内存占用恒定为一块。

    const SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    class Sha256 {
        constructor() {
            this.h = new Uint32Array([
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            ]);
            this.buf = new Uint8Array(64);
            this.bufLen = 0;
            this.total = 0;
            this.w = new Uint32Array(64);
        }

        update(data) {
            const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
            this.total += bytes.length;
            let pos = 0;
            if (this.bufLen > 0) {
                const need = Math.min(64 - this.bufLen, bytes.length);
                this.buf.set(bytes.subarray(0, need), this.bufLen);
                this.bufLen += need;
                pos = need;
                if (this.bufLen === 64) {
                    this._compress(this.buf, 0);
                    this.bufLen = 0;
                }
            }
            while (pos + 64 <= bytes.length) {
                this._compress(bytes, pos);
                pos += 64;
            }
            if (pos < bytes.length) {
                this.buf.set(bytes.subarray(pos), 0);
                this.bufLen = bytes.length - pos;
            }
            return this;
        }

        _compress(p, off) {
            const w = this.w;
            for (let i = 0; i < 16; i++) {
                const j = off + i * 4;
                w[i] = ((p[j] << 24) | (p[j + 1] << 16) | (p[j + 2] << 8) | p[j + 3]) >>> 0;
            }
            for (let i = 16; i < 64; i++) {
                const x = w[i - 15], y = w[i - 2];
                const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
                const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
            }
            let a = this.h[0], b = this.h[1], c = this.h[2], d = this.h[3];
            let e = this.h[4], f = this.h[5], g = this.h[6], hh = this.h[7];
            for (let i = 0; i < 64; i++) {
                const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
                const ch = (e & f) ^ (~e & g);
                const t1 = (hh + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
                const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) >>> 0;
                hh = g; g = f; f = e; e = (d + t1) >>> 0;
                d = c; c = b; b = a; a = (t1 + t2) >>> 0;
            }
            this.h[0] = (this.h[0] + a) >>> 0;
            this.h[1] = (this.h[1] + b) >>> 0;
            this.h[2] = (this.h[2] + c) >>> 0;
            this.h[3] = (this.h[3] + d) >>> 0;
            this.h[4] = (this.h[4] + e) >>> 0;
            this.h[5] = (this.h[5] + f) >>> 0;
            this.h[6] = (this.h[6] + g) >>> 0;
            this.h[7] = (this.h[7] + hh) >>> 0;
        }

        hex() {
            const bitHi = Math.floor(this.total / 0x20000000); // total*8 / 2^32
            const bitLo = (this.total % 0x20000000) * 8;
            this.buf[this.bufLen++] = 0x80;
            if (this.bufLen > 56) {
                this.buf.fill(0, this.bufLen);
                this._compress(this.buf, 0);
                this.bufLen = 0;
            }
            this.buf.fill(0, this.bufLen);
            const view = new DataView(this.buf.buffer);
            view.setUint32(56, bitHi);
            view.setUint32(60, bitLo);
            this._compress(this.buf, 0);
            let out = '';
            for (let i = 0; i < 8; i++) {
                out += this.h[i].toString(16).padStart(8, '0');
            }
            return out;
        }
    }

    const HASH_SLICE = 4 * 1024 * 1024;

    /** 流式计算 Blob/File 的 SHA-256；大文件不会整块进内存。 */
    async function hashBlobStream(blob, onProgress) {
        const hasher = new Sha256();
        for (let off = 0; off < blob.size; off += HASH_SLICE) {
            const end = Math.min(off + HASH_SLICE, blob.size);
            let buf;
            try {
                buf = await blob.slice(off, end).arrayBuffer();
            } catch (e) {
                const err = new Error('读取本地文件失败（' + ((e && e.name) || 'Error') + '）：' +
                    '常见于文件被其它程序占用、位于 OneDrive/网络盘或权限受限目录；' +
                    '请先复制到本地磁盘目录（如 D:\\lsftp-test）再上传');
                err.name = (e && e.name) || 'ReadError';
                throw err;
            }
            hasher.update(new Uint8Array(buf));
            // 回调可以是 async：上传校验阶段借此检查暂停 / 取消
            if (onProgress) await onProgress(end);
        }
        return hasher.hex();
    }

    // ---------------- 任务存储（sessionStorage：本标签页内跨页面共享） ----------------

    function loadTasks() {
        try { return JSON.parse(store.getItem('lsftp.tasks') || '[]'); } catch (e) { return []; }
    }

    function saveTasks(tasks) {
        store.setItem('lsftp.tasks', JSON.stringify(tasks.slice(-100)));
    }

    /**
     * 整页重新加载时对账。SPA 视图切换不会重新执行本函数（文档不卸载、传输引擎常驻），
     * 只有真正的刷新 / 重开标签页才会走到这里；此时上一轮的上传/下载流水线已随旧文档
     * 销毁，残留 running / paused 的任务必然已死，标记失败，避免列表里永远挂着一个
     * 不存在的“进行中”。
     */
    function reconcileTasks() {
        const tasks = loadTasks();
        let changed = false;
        tasks.forEach(t => {
            if (t.status === 'running' || t.status === 'paused') {
                t.status = 'failed';
                t.error = '页面重新加载，传输已中断；删除该记录后可重新传输';
                t.finishedAt = Date.now();
                t.speed = 0;
                changed = true;
            }
        });
        if (changed) saveTasks(tasks);
    }

    function addTask(name, dir, total) {
        const tasks = loadTasks();
        const task = {
            id: 't' + Date.now() + '-' + Math.random().toString(36).slice(2, 8),
            name: name, dir: dir, total: total, done: 0,
            status: 'running', error: '', ts: Date.now()
        };
        tasks.push(task);
        saveTasks(tasks);
        // 新任务立即出现在传输列表，不必等下一次 400ms 心跳
        if (typeof window !== 'undefined' && window.dispatchEvent) {
            window.dispatchEvent(new CustomEvent('lsftp:tasks-changed'));
        }
        return task;
    }

    function updateTask(id, patch) {
        const tasks = loadTasks();
        const task = tasks.find(t => t.id === id);
        if (task) {
            Object.assign(task, patch);
            saveTasks(tasks);
        }
    }

    function removeTask(id) {
        saveTasks(loadTasks().filter(t => t.id !== id));
    }

    // ---------------- 传输引擎控制信号（常驻，跨视图切换不销毁） ----------------
    //
    // 整个应用是单外壳多视图：切换“页面”只改 DOM 显隐与 URL，不重新加载文档，
    // 因此下面的 controls、并发池以及正在 await 的 fetch / 流读取都会继续存活。
    // gate() 在上传的每个分块、下载的每次 read、以及本地校验 / 收尾阶段被调用：
    // 暂停时挂起（直到 resume 唤醒），取消时抛 TaskCancelled 让流水线优雅退出。

    class TaskCancelled extends Error {
        constructor() { super('task cancelled'); this.cancelled = true; }
    }

    const engine = {
        controls: new Map(),   // taskId -> control
        pool: null             // createPool(2)，在 initApp 中初始化
    };

    function newControl(id, source) {
        const c = {
            paused: false, cancelled: false, wake: null,
            cancelStream: null, source: source || null
        };
        engine.controls.set(id, c);
        return c;
    }

    function wakeControl(c) {
        if (c.wake) { const w = c.wake; c.wake = null; w(); }
    }

    /** 暂停 / 取消检查点；返回时若被取消则抛 TaskCancelled。 */
    async function gate(id) {
        const c = engine.controls.get(id);
        if (!c) return;
        if (c.cancelled) throw new TaskCancelled();
        while (c.paused && !c.cancelled) {
            await new Promise(resolve => { c.wake = resolve; });
        }
        if (c.cancelled) throw new TaskCancelled();
    }

    function liveStatus(id) {
        const t = loadTasks().find(x => x.id === id);
        return t ? t.status : null;
    }

    function pauseTask(id) {
        const c = engine.controls.get(id);
        if (!c || c.cancelled || liveStatus(id) !== 'running') return false;
        c.paused = true;
        updateTask(id, { status: 'paused', speed: 0, speedAt: 0 });
        return true;
    }

    function resumeTask(id) {
        const c = engine.controls.get(id);
        if (!c || c.cancelled || liveStatus(id) !== 'paused') return false;
        c.paused = false;
        updateTask(id, { status: 'running' });
        wakeControl(c);
        return true;
    }

    function cancelTask(id) {
        const c = engine.controls.get(id);
        if (!c || c.cancelled) return false;
        const status = liveStatus(id);
        if (status !== 'running' && status !== 'paused') return false;
        c.cancelled = true;
        c.paused = false;
        wakeControl(c);
        if (c.cancelStream) { try { c.cancelStream(); } catch (e) { /* 流已关闭 */ } }
        updateTask(id, {
            status: 'cancelled', finishedAt: Date.now(), error: '已取消传输',
            speed: 0, speedAt: 0
        });
        return true;
    }

    function deleteTask(id) {
        cancelTask(id);                 // 仍在运行就先取消，让流水线在下一个 gate 退出
        engine.controls.delete(id);
        removeTask(id);
    }

    /** 重试需要原始 File / 目录条目，只在同一文档生命周期内可用（刷新后不提供重试）。 */
    function canRetry(id) {
        const c = engine.controls.get(id);
        return !!(c && c.source);
    }

    function retryTask(id) {
        const c = engine.controls.get(id);
        if (!c || !c.source) return false;
        const src = c.source;
        engine.controls.delete(id);
        removeTask(id);
        if (src.kind === 'upload') startUpload(src.file);
        else startDownload(src.entry);
        return true;
    }

    function startUpload(file) { engine.pool(() => uploadFile(file)); }
    function startDownload(entry) { engine.pool(() => downloadFile(entry)); }

    // ---------------- 速度采样（4s 滑动窗口） ----------------

    class SpeedMeter {
        constructor(seed) {
            this.samples = [{ t: performance.now(), b: seed || 0 }];
        }
        push(done) {
            const now = performance.now();
            this.samples.push({ t: now, b: done });
            while (this.samples.length > 2 && now - this.samples[0].t > 4000) {
                this.samples.shift();
            }
        }
        speed() {
            const first = this.samples[0];
            const last = this.samples[this.samples.length - 1];
            const dt = (last.t - first.t) / 1000;
            return dt > 0.05 ? Math.max(0, (last.b - first.b) / dt) : 0;
        }
    }

    /** 节流进度写入：每块都采样，sessionStorage 最多 150ms 写一次（VIP 10MB/s 时约 160 块/秒）。 */
    function progressWriter(taskId, seed) {
        const meter = new SpeedMeter(seed);
        let lastWrite = 0;
        return function (done, force) {
            meter.push(done);
            const now = Date.now();
            if (!force && now - lastWrite < 150) return;
            lastWrite = now;
            updateTask(taskId, { done: done, speed: meter.speed(), speedAt: now });
        };
    }

    /** 任务级并发限制（与服务端每用户上传/下载 Semaphore=2 对齐）。 */
    function createPool(limit) {
        let active = 0;
        const waiting = [];
        return function run(fn) {
            return new Promise(resolve => {
                const exec = async () => {
                    active++;
                    try { resolve(await fn()); } finally {
                        active--;
                        if (waiting.length) waiting.shift()();
                    }
                };
                if (active < limit) exec(); else waiting.push(exec);
            });
        };
    }

    // ---------------- 上传 / 下载流水线 ----------------

    async function uploadFile(file) {
        requireSession();
        const task = addTask(file.name, 'upload', file.size);
        newControl(task.id, { kind: 'upload', file: file });
        try {
            updateTask(task.id, { phase: 'verify' });
            // 整文件 SHA-256 流式计算（4 MiB 分片），大文件不会整块读入内存，
            // 也就不会在摘要阶段抛 NotReadableError / Array buffer allocation failed。
            const sizeText = (file.size / 1048576).toFixed(file.size >= 1073741824 ? 0 : 1) + ' MB';
            if (file.size >= 64 * 1024 * 1024) {
                toast('正在本地校验 ' + sizeText + ' 的 SHA-256；切换页面不影响传输，请勿刷新标签页…', 'warn');
            }
            const sha = await hashBlobStream(file, async done => {
                await gate(task.id);
                updateTask(task.id, { verifyDone: done, verifyTotal: file.size });
            });
            if (file.size >= 64 * 1024 * 1024) {
                toast('校验完成，开始上传 ' + sizeText, 'ok');
            }
            await gate(task.id);
            let uploadId;
            let offset;
            const resume = await sendFrame(T.RESUME_QUERY,
                { filename: file.name, size: file.size, sha256: sha }, T.RESUME_RESPONSE);
            if (resume.found) {
                uploadId = resume.uploadId;
                offset = resume.receivedOffset;
            } else {
                const init = await sendFrame(T.UPLOAD_INIT,
                    { filename: file.name, size: file.size, sha256: sha }, T.UPLOAD_INIT_RESPONSE);
                uploadId = init.uploadId;
                offset = init.receivedOffset;
            }
            updateTask(task.id, { phase: 'transfer', done: offset });
            const startedAt = performance.now();
            const startOffset = offset;
            const writeProgress = progressWriter(task.id, offset);
            // File.slice(64KiB) 逐块发送，块级 SHA-256 随块校验。
            // 网络抖动（浏览器 fetch 抛 TypeError: Failed to fetch，常见于切后台、
            // 端口代理断流、刷新页面）时不能把整个任务判死：先重试当前块，
            // 仍失败就 RESUME_QUERY 问服务端真实偏移后继续，最多恢复 5 次。
            let recoveries = 0;
            while (offset < file.size) {
                await gate(task.id);
                const chunk = await file.slice(offset, Math.min(offset + CHUNK, file.size)).arrayBuffer();
                const chunkSha = await sha256Hex(chunk);
                await gate(task.id);   // 发送前再检查一次，暂停能在本块发出前生效
                try {
                    const ack = await sendChunk(uploadId, offset, chunk, chunkSha);
                    offset = ack.receivedOffset;
                } catch (err) {
                    // 只对“网络层失败”“响应丢失后重试同 Seq 被判重放（4091）”和
                    // “服务端已收过这一块（偏移不连续）”做恢复；
                    // 块哈希不符等真实数据错误直接失败，避免无意义重试。
                    const recoverable = !(err instanceof FrameError) ||
                        err.code === 4091 ||
                        (err.code === 4001 && /does not continue/.test(err.message || ''));
                    if (!recoverable) {
                        throw err;
                    }
                    if (recoveries >= 5) {
                        throw new Error('上传中断（' + (err.message || err) + '），已收 ' +
                            offset + '/' + file.size + ' 字节；重新选择同一文件可续传');
                    }
                    recoveries++;
                    updateTask(task.id, { recoveries: recoveries });
                    toast('网络中断，正在从服务端确认进度并续传（第 ' + recoveries + ' 次）', 'warn');
                    const state = await sendFrame(T.RESUME_QUERY,
                        { filename: file.name, size: file.size, sha256: sha }, T.RESUME_RESPONSE);
                    if (!state.found) {
                        throw err;
                    }
                    offset = state.receivedOffset;
                }
                writeProgress(offset, offset >= file.size);
            }
            // COMPLETE 触发服务端整文件重哈希 + 逐块加密落盘，大文件需要数秒
            await gate(task.id);
            updateTask(task.id, { phase: 'finalize', done: file.size, speed: 0 });
            const done = await sendFrame(T.UPLOAD_COMPLETE, { uploadId: uploadId }, T.UPLOAD_COMPLETE_RESPONSE);
            if (done.sha256 !== sha || done.size !== file.size) {
                throw new Error('整体 SHA-256 校验失败');
            }
            await gate(task.id);   // 收尾期间仍可取消
            const elapsed = (performance.now() - startedAt) / 1000;
            updateTask(task.id, {
                status: 'completed', phase: 'done', done: file.size, finishedAt: Date.now(),
                avgSpeed: elapsed > 0.2 ? (file.size - startOffset) / elapsed : 0
            });
            toast('上传完成：' + file.name, 'ok');
            return true;
        } catch (e) {
            if (e && e.cancelled) {
                updateTask(task.id, {
                    status: 'cancelled', finishedAt: Date.now(), error: '已取消传输',
                    speed: 0, speedAt: 0
                });
                toast('已取消上传：' + file.name, 'warn');
                return false;
            }
            updateTask(task.id, { status: 'failed', finishedAt: Date.now(), error: e.message || String(e) });
            toast('上传失败：' + file.name + '（' + (e.message || e) + '）', 'err');
            return false;
        }
    }

    async function downloadFile(entry) {
        requireSession();
        const task = addTask(entry.filename, 'download', entry.size);
        const control = newControl(task.id, { kind: 'download', entry: entry });
        try {
            updateTask(task.id, { phase: 'transfer' });
            await gate(task.id);
            const resp = await openStream(T.FILE_REQUEST, { fileId: entry.fileId, offset: 0 });
            const size = Number(resp.headers.get('LSFTP-File-Size'));
            const expectedSha = resp.headers.get('LSFTP-File-Sha256');
            // 服务端用 URLEncoder.encode：空格被编成 '+'，decodeURIComponent 不会还原，
            // 必须先替换回空格，否则含空格的文件名下载后变成 "my+file.txt"。
            const nameHeader = resp.headers.get('LSFTP-File-Name');
            const filename = nameHeader
                ? decodeURIComponent(nameHeader.replace(/\+/g, ' '))
                : entry.filename;
            updateTask(task.id, { total: size });
            const startedAt = performance.now();
            const writeProgress = progressWriter(task.id, 0);
            const reader = resp.body.getReader();
            // 取消时中断底层流，让阻塞中的 read() 立即返回，gate 随后抛 TaskCancelled
            control.cancelStream = () => reader.cancel().catch(() => {});
            const parts = [];
            let received = 0;
            for (;;) {
                await gate(task.id);
                const result = await reader.read();
                if (result.done) break;
                parts.push(result.value);
                received += result.value.length;
                writeProgress(received, false);
            }
            await gate(task.id);
            writeProgress(received, true);
            if (received !== size) {
                throw new Error('下载不完整：' + received + '/' + size);
            }
            await gate(task.id);
            updateTask(task.id, { phase: 'verify', done: size, speed: 0 });
            const blob = new Blob(parts);
            const sha = await hashBlobStream(blob, async () => gate(task.id));
            await gate(task.id);
            if (sha !== expectedSha) {
                throw new Error('SHA-256 校验失败');
            }
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(a.href), 10000);
            const elapsed = (performance.now() - startedAt) / 1000;
            updateTask(task.id, {
                status: 'completed', phase: 'done', done: size, finishedAt: Date.now(),
                avgSpeed: elapsed > 0.2 ? size / elapsed : 0
            });
            toast('下载完成：' + filename, 'ok');
            return true;
        } catch (e) {
            if (e && e.cancelled) {
                updateTask(task.id, {
                    status: 'cancelled', finishedAt: Date.now(), error: '已取消传输',
                    speed: 0, speedAt: 0
                });
                toast('已取消下载：' + entry.filename, 'warn');
                return false;
            }
            updateTask(task.id, { status: 'failed', finishedAt: Date.now(), error: e.message || String(e) });
            toast('下载失败：' + entry.filename + '（' + (e.message || e) + '）', 'err');
            return false;
        }
    }

    // ---------------- 通用 UI 工具 ----------------

    function toast(message, kind) {
        const box = document.getElementById('toasts');
        if (!box) return;
        const el = document.createElement('div');
        el.className = 'toast ' + (kind || '');
        el.textContent = message;
        box.appendChild(el);
        requestAnimationFrame(() => el.classList.add('show'));
        setTimeout(() => {
            el.classList.remove('show');
            setTimeout(() => el.remove(), 260);
        }, 4200);
    }

    function formatSize(n) {
        if (n < 1024) return n + ' B';
        if (n < 1048576) return (n / 1024).toFixed(1) + ' KiB';
        if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MiB';
        return (n / 1073741824).toFixed(2) + ' GiB';
    }

    function formatSpeed(bytesPerSec) {
        return formatSize(Math.max(0, Math.round(bytesPerSec || 0))) + '/s';
    }

    function formatEta(seconds) {
        if (!isFinite(seconds) || seconds < 0) return '';
        const s = Math.ceil(seconds);
        if (s < 60) return '剩余 ' + s + ' 秒';
        if (s < 3600) return '剩余 ' + Math.floor(s / 60) + ' 分 ' + (s % 60) + ' 秒';
        return '剩余 ' + Math.floor(s / 3600) + ' 小时 ' + Math.floor((s % 3600) / 60) + ' 分';
    }

    /** 任务的进度视图：校验/收尾/传输/完成/失败各阶段的百分比、文案与速度。 */
    function taskView(t) {
        const total = t.total || 0;
        const done = Math.min(t.done || 0, total);
        if (t.status === 'paused' || t.status === 'cancelled') {
            const pct = total > 0 ? Math.min(100, Math.round(done / total * 100)) : 0;
            const label = t.status === 'paused' ? '已暂停' : '已取消';
            return {
                pct: pct, text: pct + '%', fill: t.status,
                meta: label + ' · ' + formatSize(done) + ' / ' + formatSize(total), speed: '—'
            };
        }
        if (t.status === 'running' && t.phase === 'verify') {
            if (t.dir === 'upload') {
                const vt = t.verifyTotal || total;
                const pct = vt > 0 ? Math.min(100, Math.round((t.verifyDone || 0) / vt * 100)) : 0;
                return { pct: pct, text: '校验 ' + pct + '%', fill: 'verify', meta: '本地 SHA-256 校验中', speed: '—' };
            }
            return { pct: 100, text: '校验', fill: 'verify', meta: 'SHA-256 完整性校验', speed: '—' };
        }
        if (t.status === 'running' && t.phase === 'finalize') {
            return { pct: 100, text: '收尾', fill: 'verify', meta: '服务端校验并加密', speed: '—' };
        }
        const pct = total > 0 ? Math.min(100, Math.round(done / total * 100)) : 0;
        let speed = '—';
        let eta = '';
        if (t.status === 'running') {
            const fresh = t.speedAt && Date.now() - t.speedAt < 3000;
            const sp = fresh ? (t.speed || 0) : 0;
            speed = formatSpeed(sp);
            if (sp > 0 && total > done) eta = formatEta((total - done) / sp);
        } else if (t.status === 'completed' && t.avgSpeed > 0) {
            speed = formatSpeed(t.avgSpeed);
        }
        const fill = t.status === 'completed' ? 'done' : t.status === 'failed' ? 'failed' : '';
        const meta = formatSize(done) + ' / ' + formatSize(total) + (eta ? ' · ' + eta : '');
        return { pct: pct, text: pct + '%', fill: fill, meta: meta, speed: speed };
    }

    function formatTime(iso) {
        const d = new Date(iso);
        return isNaN(d.getTime()) ? String(iso) : d.toLocaleString('zh-CN', { hour12: false });
    }

    function escapeHtml(value) {
        return String(value).replace(/[&<>"']/g, c => ({
            '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
        }[c]));
    }

    // ---------------- 视觉辅助（仅渲染层，不影响协议） ----------------

    function fileKind(name) {
        const ext = String(name).split('.').pop().toLowerCase();
        if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'bmp', 'ico'].includes(ext)) return 'image';
        if (['zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'bz2'].includes(ext)) return 'archive';
        if (['pdf', 'doc', 'docx', 'txt', 'md', 'xls', 'xlsx', 'ppt', 'pptx', 'csv', 'rtf'].includes(ext)) return 'doc';
        if (['js', 'ts', 'java', 'py', 'c', 'cpp', 'h', 'go', 'rs', 'html', 'css', 'json', 'xml', 'sh', 'yml', 'yaml'].includes(ext)) return 'code';
        return 'file';
    }

    function fileIcon(name) {
        const kind = fileKind(name);
        const id = { image: 'i-image', archive: 'i-archive', doc: 'i-doc', code: 'i-code', file: 'i-file' }[kind];
        return { kind: kind, svg: '<svg class="ico"><use href="#' + id + '"/></svg>' };
    }

    function setStat(id, value) {
        const el = document.getElementById(id);
        if (!el) return;
        const s = String(value);
        if (el.textContent !== s) {
            el.textContent = s;
            el.classList.remove('bump');
            void el.offsetWidth;
            el.classList.add('bump');
        }
    }

    const EVENT_CLASS = {
        LOGIN_FAIL: 'fail', LOCKED: 'fail', AUTH_FAIL: 'fail', REPLAY: 'fail', FORBIDDEN: 'fail',
        TRAVERSAL: 'fail', INTEGRITY_FAIL: 'fail', INTERNAL_ERROR: 'fail',
        RATE_LIMITED: 'warn', QUOTA_EXCEEDED: 'warn',
        REGISTER: 'info', LOGIN_SUCCESS: 'info', LOGOUT: 'info',
        UPLOAD_INIT: 'violet', UPLOAD_CHUNK: 'violet', UPLOAD_COMPLETE: 'violet',
        RESUME_QUERY: 'violet', DOWNLOAD: 'violet', DELETE: 'violet'
    };

    function eventBadge(event) {
        const e = String(event == null ? '' : event);
        const cls = EVENT_CLASS[e] ? ' ' + EVENT_CLASS[e] : '';
        return '<span class="badge' + cls + '">' + escapeHtml(e) + '</span>';
    }

    function emptyRow(colspan, icon, title, sub) {
        return '<tr class="empty-row"><td colspan="' + colspan + '"><div class="empty">' +
            '<span class="empty-ico"><svg class="ico"><use href="#' + icon + '"/></svg></span>' +
            '<span class="empty-title">' + escapeHtml(title) + '</span>' +
            (sub ? '<span class="empty-sub">' + escapeHtml(sub) + '</span>' : '') +
            '</div></td></tr>';
    }

    function initNav() {
        const nameEl = document.getElementById('nav-username');
        if (nameEl) nameEl.textContent = username() || '未登录';
        const roleEl = document.getElementById('nav-role');
        if (roleEl) {
            roleEl.textContent = role() === 'ADMIN' ? '管理员 · ADMIN' : '成员 · USER';
            roleEl.classList.toggle('is-admin', role() === 'ADMIN');
        }
        const avatarEl = document.getElementById('nav-avatar');
        if (avatarEl) avatarEl.textContent = (username() || '·').trim().charAt(0).toUpperCase() || '·';
        const auditLink = document.getElementById('nav-audit');
        if (auditLink && role() === 'ADMIN') auditLink.hidden = false;
        const logoutBtn = document.getElementById('logout-btn');
        if (logoutBtn) logoutBtn.addEventListener('click', async () => {
            try { await sendFrame(T.LOGOUT_REQUEST, {}, T.LOGOUT_RESPONSE); } catch (e) { /* 忽略 */ }
            clearSession();
            location.replace('/login');
        });
        // 心跳守护：每 15s 一次 HEARTBEAT，维持会话滑动过期（与 CLI HeartbeatDaemon 相同约定）
        setInterval(() => {
            if (token()) sendFrame(T.HEARTBEAT_REQUEST, {}, T.HEARTBEAT_RESPONSE).catch(() => {});
        }, 15000);
    }

    // ---------------- 页面 ----------------

    function initLoginPage() {
        if (token()) { location.replace('/'); return; }
        const tabLogin = document.getElementById('tab-login');
        const tabRegister = document.getElementById('tab-register');
        const loginForm = document.getElementById('login-form');
        const registerForm = document.getElementById('register-form');

        function selectTab(showLogin) {
            tabLogin.classList.toggle('active', showLogin);
            tabRegister.classList.toggle('active', !showLogin);
            loginForm.hidden = !showLogin;
            registerForm.hidden = showLogin;
        }
        tabLogin.addEventListener('click', () => selectTab(true));
        tabRegister.addEventListener('click', () => selectTab(false));

        loginForm.addEventListener('submit', async ev => {
            ev.preventDefault();
            const name = document.getElementById('login-username').value.trim();
            const pass = document.getElementById('login-password').value;
            try {
                const resp = await sendFrame(T.LOGIN_REQUEST,
                    { username: name, password: pass }, T.LOGIN_RESPONSE, true);
                setSession(resp, name);
                location.replace('/');
            } catch (e) {
                toast('登录失败：' + e.message, 'err');
            }
        });

        registerForm.addEventListener('submit', async ev => {
            ev.preventDefault();
            const name = document.getElementById('register-username').value.trim();
            const pass = document.getElementById('register-password').value;
            const confirm = document.getElementById('register-confirm').value;
            if (pass !== confirm) { toast('两次输入的密码不一致', 'err'); return; }
            try {
                await sendFrame(T.REGISTER_REQUEST,
                    { username: name, password: pass }, T.REGISTER_RESPONSE, true);
                toast('注册成功，请登录', 'ok');
                selectTab(true);
                document.getElementById('login-username').value = name;
            } catch (e) {
                toast('注册失败：' + e.message, 'err');
            }
        });
    }

    // ---------------- 应用外壳：单文档多视图 ----------------
    //
    // 三个 view 同处一个文档，导航用 History API 只切换显隐，绝不重新加载页面。
    // 传输引擎（controls / pool / 正在 await 的 fetch 与流读取）因此常驻，
    // 切换“页面”不会暂停传输；整页刷新才会触发 reconcileTasks 对账。

    const VIEWS = {
        transfer: { id: 'view-transfer', url: '/', title: 'LSFTP · 传输文件' },
        files:    { id: 'view-files',    url: '/?view=files', title: 'LSFTP · 文件管理' },
        audit:    { id: 'view-audit',    url: '/admin/audit', title: 'LSFTP · 审计日志' }
    };

    function viewFromLocation() {
        if (location.pathname === '/admin/audit') return 'audit';
        if (location.pathname === '/tasks') return 'transfer';
        if (new URLSearchParams(location.search).get('view') === 'files') return 'files';
        return 'transfer';
    }

    function statusInfo(t) {
        if (t.status === 'running') {
            const text = t.phase === 'verify' ? '校验中' : t.phase === 'finalize' ? '收尾中' : '进行中';
            return { text: text, cls: 'run' };
        }
        if (t.status === 'paused') return { text: '已暂停', cls: 'warn' };
        if (t.status === 'completed') return { text: '已完成', cls: 'ok' };
        if (t.status === 'failed') return { text: '失败', cls: 'fail' };
        if (t.status === 'cancelled') return { text: '已取消', cls: '' };
        return { text: String(t.status), cls: '' };
    }

    function taskCategory(t) {
        if (t.status === 'running' || t.status === 'paused') return 'running';
        if (t.status === 'completed') return 'completed';
        return 'failed';   // failed / cancelled
    }

    /** 每个条目的操作按钮：按钮集合与状态严格跟随任务状态。 */
    function actionButtons(t) {
        const b = (act, label, icon, cls) =>
            '<button type="button" class="btn mini ' + (cls || '') + '" data-act="' + act + '">' +
            '<svg class="ico"><use href="#' + icon + '"/></svg>' + label + '</button>';
        if (t.status === 'running') {
            return b('pause', '暂停', 'i-pause') + b('cancel', '取消', 'i-close', 'danger');
        }
        if (t.status === 'paused') {
            return b('resume', '继续', 'i-play', 'primary') + b('cancel', '取消', 'i-close', 'danger');
        }
        const retryable = t.status === 'failed' || t.status === 'cancelled';
        const retry = retryable && canRetry(t.id) ? b('retry', '重试', 'i-refresh') : '';
        return retry + b('remove', '删除', 'i-trash', 'danger');
    }

    function initApp() {
        requireSession();
        reconcileTasks();
        initNav();
        engine.pool = createPool(2);

        // ---- 路由：pushState 切换视图，文档不卸载 ----
        function showView(view) {
            if (!VIEWS[view]) view = 'transfer';
            Object.keys(VIEWS).forEach(v => {
                const el = document.getElementById(VIEWS[v].id);
                if (el) el.hidden = (v !== view);
            });
            document.querySelectorAll('.nav-links a[data-view]').forEach(a => {
                a.classList.toggle('active', a.getAttribute('data-view') === view);
            });
            document.title = VIEWS[view].title;
            if (view === 'files') refreshFiles();
            if (view === 'audit') refreshAudit();
        }

        function navigate(view) {
            if (!VIEWS[view]) return;
            history.pushState({ view: view }, '', VIEWS[view].url);
            showView(view);
        }

        document.addEventListener('click', ev => {
            const link = ev.target.closest('[data-view]');
            if (!link) return;
            const view = link.getAttribute('data-view');
            if (!VIEWS[view]) return;
            ev.preventDefault();
            navigate(view);
        });
        window.addEventListener('popstate', () => showView(viewFromLocation()));

        // ---- 传输视图：统计 / 筛选 / 列表 ----
        const transferList = document.getElementById('task-table');
        const chips = document.getElementById('task-filters');
        const transferRows = new Map();
        let filter = 'all';
        let lastTransferKey = '';
        let lastOrderKey = '';

        function createItem(t) {
            const el = document.createElement('div');
            el.className = 'transfer-item';
            el.setAttribute('data-id', t.id);
            const up = t.dir === 'upload';
            const ic = fileIcon(t.name);
            el.innerHTML =
                '<div class="ti-info">' +
                '<span class="file-ico k-' + ic.kind + '">' + ic.svg + '</span>' +
                '<div class="ti-text">' +
                '<span class="ti-name truncate" title="' + escapeHtml(t.name) + '">' + escapeHtml(t.name) + '</span>' +
                '<span class="ti-sub"><span class="dir ' + (up ? 'up' : 'down') + '">' +
                '<svg class="ico"><use href="#' + (up ? 'i-arrow-up' : 'i-arrow-down') + '"/></svg>' +
                (up ? '上传' : '下载') + '</span><span class="ti-meta"></span></span>' +
                '</div></div>' +
                '<div class="ti-progress">' +
                '<div class="ti-progress-top"><span class="ti-stage"></span><span class="ti-pct"></span></div>' +
                '<div class="progress-track"><div class="progress-fill"></div></div>' +
                '<div class="ti-error truncate"></div>' +
                '</div>' +
                '<div class="ti-actions"></div>';
            return el;
        }

        function emptyTransferList(curFilter) {
            const sub = curFilter === 'all' ? '' : '该筛选条件下没有任务';
            return '<div class="empty"><span class="empty-ico"><svg class="ico"><use href="#i-transfer"/></svg></span>' +
                '<span class="empty-title">暂无传输任务</span>' +
                (sub ? '<span class="empty-sub">' + escapeHtml(sub) + '</span>' : '') + '</div>';
        }

        function renderTransfers(force) {
            const tasks = loadTasks();
            const all = tasks.length;
            const active = tasks.filter(t => t.status === 'running' || t.status === 'paused').length;
            const done = tasks.filter(t => t.status === 'completed').length;
            const failed = tasks.filter(t => t.status === 'failed' || t.status === 'cancelled').length;
            setStat('task-active', active);
            setStat('task-done', done);
            setStat('task-failed', failed);
            setStat('task-total', all);
            setStat('chip-all', all);
            setStat('chip-running', active);
            setStat('chip-completed', done);
            setStat('chip-failed', failed);

            const ordered = tasks.slice().reverse();
            const visible = ordered.filter(t => filter === 'all' || taskCategory(t) === filter);
            const meta = document.getElementById('task-meta');
            if (meta) {
                meta.textContent = !all ? ''
                    : filter === 'all' ? ('共 ' + all + ' 个任务')
                    : ('显示 ' + visible.length + ' / ' + all + ' 个任务');
            }

            // 秒级时间桶让速度随时间衰减；状态 / 按钮变化通过 force 立即重绘
            const key = JSON.stringify(tasks) + '|' + filter + '|' + Math.floor(Date.now() / 1000);
            if (!force && key === lastTransferKey) return;
            lastTransferKey = key;

            if (!visible.length) {
                transferRows.forEach(el => el.remove());
                transferRows.clear();
                lastOrderKey = '';
                transferList.innerHTML = emptyTransferList(filter);
                return;
            }
            const emptyEl = transferList.querySelector('.empty');
            if (emptyEl) emptyEl.remove();

            const seen = new Set();
            visible.forEach(t => {
                seen.add(t.id);
                let el = transferRows.get(t.id);
                if (!el) {
                    el = createItem(t);
                    transferRows.set(t.id, el);
                }
                const v = taskView(t);
                const si = statusInfo(t);
                el.setAttribute('data-status', t.status);
                el.setAttribute('data-category', taskCategory(t));
                const nameEl = el.querySelector('.ti-name');
                nameEl.textContent = t.name;
                nameEl.title = t.name;
                el.querySelector('.ti-meta').textContent =
                    v.meta + (v.speed !== '—' ? ' · ' + v.speed : '');
                el.querySelector('.ti-stage').innerHTML =
                    '<span class="badge ' + si.cls + '">' + si.text + '</span>';
                el.querySelector('.ti-pct').textContent = v.text;
                const fill = el.querySelector('.progress-fill');
                fill.style.width = v.pct + '%';
                fill.className = 'progress-fill' + (v.fill ? ' ' + v.fill : '');
                const errEl = el.querySelector('.ti-error');
                errEl.textContent = t.status === 'failed' ? ('失败：' + (t.error || ''))
                    : t.status === 'cancelled' ? (t.error || '已取消传输') : '';
                errEl.title = errEl.textContent;
                // 只在按钮集合变化时替换 DOM，避免 400ms 轮询把按钮重建导致点不中
                const actionKey = t.status + '|' + (canRetry(t.id) ? '1' : '0');
                if (el.dataset.actionKey !== actionKey) {
                    el.dataset.actionKey = actionKey;
                    el.querySelector('.ti-actions').innerHTML = actionButtons(t);
                }
            });
            transferRows.forEach((el, id) => {
                if (!seen.has(id)) { el.remove(); transferRows.delete(id); }
            });
            // 只在顺序变化时重排 DOM，避免 400ms 轮询移动元素打断正在进行的按钮点击
            const orderKey = visible.map(t => t.id).join(',');
            if (orderKey !== lastOrderKey) {
                visible.forEach(t => transferList.appendChild(transferRows.get(t.id)));
                lastOrderKey = orderKey;
            }
        }

        chips.addEventListener('click', ev => {
            const chip = ev.target.closest('[data-filter]');
            if (!chip) return;
            filter = chip.getAttribute('data-filter');
            chips.querySelectorAll('.chip').forEach(c => c.classList.toggle('active', c === chip));
            renderTransfers(true);
        });

        transferList.addEventListener('click', ev => {
            const btn = ev.target.closest('[data-act]');
            if (!btn) return;
            const item = btn.closest('.transfer-item');
            if (!item) return;
            const id = item.getAttribute('data-id');
            const act = btn.getAttribute('data-act');
            if (act === 'pause') pauseTask(id);
            else if (act === 'resume') resumeTask(id);
            else if (act === 'cancel') cancelTask(id);
            else if (act === 'remove') deleteTask(id);
            else if (act === 'retry') retryTask(id);
            renderTransfers(true);
        });

        document.getElementById('clear-tasks-btn').addEventListener('click', () => {
            const tasks = loadTasks();
            const activeTasks = tasks.filter(t => t.status === 'running' || t.status === 'paused');
            tasks.forEach(t => {
                if (t.status !== 'running' && t.status !== 'paused') engine.controls.delete(t.id);
            });
            if (activeTasks.length) {
                toast('已保留 ' + activeTasks.length + ' 个进行中的任务，仅清理已结束的记录', 'warn');
            }
            saveTasks(activeTasks);
            renderTransfers(true);
        });

        // ---- 上传入口（只在传输文件视图） ----
        const uploadInput = document.getElementById('upload-input');
        uploadInput.addEventListener('change', () => {
            const files = Array.from(uploadInput.files || []);
            uploadInput.value = '';
            if (!files.length) return;
            files.forEach(f => startUpload(f));
            renderTransfers(true);
        });

        // ---- 全局浮动传输面板（所有视图常驻） ----
        const dock = document.getElementById('transfer-dock');
        const dockBody = document.getElementById('dock-body');
        const dockCount = document.getElementById('dock-count');
        const dockTotalSpeed = document.getElementById('dock-total-speed');
        const dockToggle = document.getElementById('dock-toggle');
        const dockItems = new Map();
        const knownActive = new Set();
        let dockDismissed = false;
        let lastDockKey = '';

        function applyDockMin() {
            const min = store.getItem('lsftp.dockMin') === '1';
            dock.classList.toggle('min', min);
            dockToggle.setAttribute('aria-expanded', String(!min));
            dockToggle.title = min ? '展开' : '收起';
            const use = dockToggle.querySelector('use');
            if (use) use.setAttribute('href', min ? '#i-chevron-up' : '#i-chevron-down');
        }
        dockToggle.addEventListener('click', () => {
            store.setItem('lsftp.dockMin', dock.classList.contains('min') ? '0' : '1');
            applyDockMin();
        });
        document.getElementById('dock-close').addEventListener('click', () => {
            dockDismissed = true;
            dock.hidden = true;
        });
        applyDockMin();

        function createDockItem(t) {
            const el = document.createElement('div');
            el.className = 'dock-item';
            const up = t.dir === 'upload';
            el.innerHTML =
                '<span class="dir ' + (up ? 'up' : 'down') + ' dock-dir"><svg class="ico"><use href="#' +
                (up ? 'i-arrow-up' : 'i-arrow-down') + '"/></svg></span>' +
                '<div class="dock-main">' +
                '<div class="dock-line"><span class="dock-name truncate" title="' + escapeHtml(t.name) + '">' +
                escapeHtml(t.name) + '</span><span class="dock-pct"></span></div>' +
                '<div class="progress-track"><div class="progress-fill"></div></div>' +
                '<div class="dock-line dock-sub"><span class="dock-meta truncate"></span><span class="dock-rate"></span></div>' +
                '</div>';
            return el;
        }

        function renderDock() {
            const tasks = loadTasks();
            const now = Date.now();
            const active = tasks.filter(t => t.status === 'running' || t.status === 'paused');
            active.forEach(t => {
                if (!knownActive.has(t.id)) {
                    knownActive.add(t.id);
                    dockDismissed = false;
                }
            });
            const recent = tasks.filter(t =>
                (t.status === 'completed' || t.status === 'failed' || t.status === 'cancelled') &&
                t.finishedAt && now - t.finishedAt < 8000);
            const visible = active.concat(recent).sort((a, b) => b.ts - a.ts).slice(0, 6);
            if (!visible.length || dockDismissed) {
                dock.hidden = true;
                dockItems.forEach(el => el.remove());
                dockItems.clear();
                lastDockKey = '';
                return;
            }
            dock.hidden = false;
            const key = JSON.stringify(visible) + '|' + Math.floor(now / 1000);
            if (key === lastDockKey) return;
            lastDockKey = key;
            dockCount.textContent = active.length ? active.length + ' 进行中' : '已完成';
            let totalSpeed = 0;
            active.forEach(t => {
                if (t.status === 'running' && t.phase === 'transfer' && t.speedAt && now - t.speedAt < 3000) {
                    totalSpeed += t.speed || 0;
                }
            });
            dockTotalSpeed.textContent = totalSpeed > 0 ? formatSpeed(totalSpeed) : '';
            const seen = new Set();
            visible.forEach(t => {
                seen.add(t.id);
                let el = dockItems.get(t.id);
                if (!el) { el = createDockItem(t); dockItems.set(t.id, el); }
                const v = taskView(t);
                const fill = el.querySelector('.progress-fill');
                fill.style.width = v.pct + '%';
                fill.className = 'progress-fill' + (v.fill ? ' ' + v.fill : '');
                el.querySelector('.dock-pct').textContent = v.text;
                const meta = el.querySelector('.dock-meta');
                meta.textContent = t.status === 'completed' ? '已完成 · ' + v.meta
                    : t.status === 'failed' ? '失败：' + (t.error || '')
                    : t.status === 'cancelled' ? '已取消'
                    : t.status === 'paused' ? '已暂停 · ' + v.meta
                    : v.meta;
                meta.title = meta.textContent;
                el.querySelector('.dock-rate').textContent = v.speed;
                dockBody.appendChild(el);
            });
            dockItems.forEach((el, id) => {
                if (!seen.has(id)) { el.remove(); dockItems.delete(id); }
            });
        }

        // ---- 文件管理视图 ----
        const fileTbody = document.getElementById('file-tbody');
        let entries = [];

        async function refreshFiles() {
            try {
                const resp = await sendFrame(T.CATALOG_REQUEST, {}, T.CATALOG_RESPONSE);
                entries = resp.files || [];
                renderFiles();
            } catch (e) {
                toast('目录加载失败：' + e.message, 'err');
            }
        }

        function renderFiles() {
            const total = entries.reduce((s, f) => s + (f.size || 0), 0);
            setStat('stat-count', entries.length);
            setStat('stat-size', formatSize(total));
            if (!entries.length) {
                fileTbody.innerHTML = emptyRow(5, 'i-inbox', '暂无文件');
                return;
            }
            fileTbody.innerHTML = entries.map((f, i) => {
                const ic = fileIcon(f.filename);
                return '<tr>' +
                    '<td><div class="cell-file"><span class="file-ico k-' + ic.kind + '">' + ic.svg + '</span>' +
                    '<a class="file-link truncate" data-idx="' + i + '" title="' + escapeHtml(f.filename) + '">' + escapeHtml(f.filename) + '</a></div></td>' +
                    '<td class="num">' + formatSize(f.size) + '</td>' +
                    '<td class="hide-sm"><div class="cell-hash"><span class="mono truncate" title="' + escapeHtml(f.sha256) + '">' + escapeHtml(f.sha256.slice(0, 16)) + '…</span>' +
                    '<button class="icon-btn" type="button" data-copy="' + escapeHtml(f.sha256) + '" title="复制完整 SHA-256"><svg class="ico"><use href="#i-copy"/></svg></button></div></td>' +
                    '<td class="muted small">' + formatTime(f.createdAt) + '</td>' +
                    '<td><div class="row-actions">' +
                    '<button class="btn ghost" data-download="' + i + '" type="button"><svg class="ico"><use href="#i-download"/></svg>下载</button>' +
                    '<button class="btn danger" data-delete="' + i + '" type="button"><svg class="ico"><use href="#i-trash"/></svg>删除</button>' +
                    '</div></td>' +
                    '</tr>';
            }).join('');
        }

        const drawer = document.getElementById('file-drawer');
        const drawerOverlay = document.getElementById('drawer-overlay');
        function openDrawer(f) {
            document.getElementById('detail-name').textContent = f.filename;
            document.getElementById('detail-size').textContent = formatSize(f.size) + '（' + f.size + ' 字节）';
            document.getElementById('detail-sha').textContent = f.sha256;
            document.getElementById('detail-id').textContent = f.fileId;
            document.getElementById('detail-time').textContent = formatTime(f.createdAt);
            drawerOverlay.hidden = false;
            requestAnimationFrame(() => { drawerOverlay.classList.add('open'); drawer.classList.add('open'); });
        }
        function closeDrawer() {
            drawerOverlay.classList.remove('open');
            drawer.classList.remove('open');
            setTimeout(() => { drawerOverlay.hidden = true; }, 260);
        }
        document.getElementById('drawer-close').addEventListener('click', closeDrawer);
        drawerOverlay.addEventListener('click', closeDrawer);

        const confirmOverlay = document.getElementById('confirm-overlay');
        let pendingDelete = null;
        function askDelete(f) {
            pendingDelete = f;
            document.getElementById('confirm-text').textContent = '确定删除「' + f.filename + '」吗？删除后不可恢复。';
            confirmOverlay.hidden = false;
            requestAnimationFrame(() => confirmOverlay.classList.add('open'));
        }
        function closeConfirm() {
            confirmOverlay.classList.remove('open');
            setTimeout(() => { confirmOverlay.hidden = true; }, 260);
            pendingDelete = null;
        }
        document.getElementById('confirm-cancel').addEventListener('click', closeConfirm);
        document.getElementById('confirm-ok').addEventListener('click', async () => {
            const f = pendingDelete;
            closeConfirm();
            if (!f) return;
            try {
                await sendFrame(T.DELETE_REQUEST, { fileId: f.fileId }, T.DELETE_RESPONSE);
                toast('已删除：' + f.filename, 'ok');
                refreshFiles();
            } catch (e) {
                toast('删除失败：' + e.message, 'err');
            }
        });

        fileTbody.addEventListener('click', ev => {
            const link = ev.target.closest('[data-idx]');
            if (link) { openDrawer(entries[Number(link.dataset.idx)]); return; }
            const dl = ev.target.closest('[data-download]');
            if (dl) {
                startDownload(entries[Number(dl.dataset.download)]);
                toast('已加入传输队列，可在「传输文件」查看进度', 'ok');
                return;
            }
            const del = ev.target.closest('[data-delete]');
            if (del) askDelete(entries[Number(del.dataset.delete)]);
        });

        document.getElementById('refresh-btn').addEventListener('click', refreshFiles);

        // ---- 审计视图 ----
        const auditTbody = document.getElementById('audit-tbody');
        async function refreshAudit() {
            try {
                const resp = await fetch('/admin/api/audit', { headers: { 'LSFTP-Token': token() } });
                if (resp.status === 401) { clearSession(); location.replace('/login'); return; }
                if (resp.status === 403) {
                    auditTbody.innerHTML = emptyRow(6, 'i-lock', '仅管理员可见');
                    return;
                }
                if (!resp.ok) throw new Error('HTTP ' + resp.status);
                const rows = await resp.json();
                if (!rows.length) {
                    auditTbody.innerHTML = emptyRow(6, 'i-audit', '暂无审计记录');
                    return;
                }
                auditTbody.innerHTML = rows.map(r =>
                    '<tr>' +
                    '<td class="muted small">' + formatTime(r.ts) + '</td>' +
                    '<td>' + (r.userId == null ? '—' : r.userId) + '</td>' +
                    '<td class="mono">' + escapeHtml(r.ip || '—') + '</td>' +
                    '<td>' + eventBadge(r.event) + '</td>' +
                    '<td class="muted small"><span class="truncate" title="' + escapeHtml(r.detail || '') + '">' + escapeHtml(r.detail || '') + '</span></td>' +
                    '<td>' + (r.success ? '<span class="badge ok">成功</span>' : '<span class="badge fail">失败</span>') + '</td>' +
                    '</tr>').join('');
            } catch (e) {
                toast('审计加载失败：' + e.message, 'err');
            }
        }
        document.getElementById('audit-refresh-btn').addEventListener('click', refreshAudit);

        // ---- Esc 关闭弹窗 / 抽屉 ----
        document.addEventListener('keydown', ev => {
            if (ev.key !== 'Escape') return;
            if (!confirmOverlay.hidden) closeConfirm();
            else if (!drawerOverlay.hidden) closeDrawer();
        });

        // ---- 统一心跳：传输列表与浮动面板在所有视图下持续渲染 ----
        function tick() { renderTransfers(false); renderDock(); }
        window.addEventListener('lsftp:tasks-changed', () => { renderTransfers(true); renderDock(); });
        showView(viewFromLocation());
        tick();
        setInterval(tick, 400);
        window.addEventListener('storage', () => { renderTransfers(true); renderDock(); });
    }

    return {
        sendFrame: sendFrame,
        uploadFile: uploadFile,
        downloadFile: downloadFile,
        initLoginPage: initLoginPage,
        initApp: initApp
    };
})();