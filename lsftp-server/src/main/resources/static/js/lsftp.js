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

    /** 控制帧：sendFrame(type, dto) 自动携带 Version/Type/Seq/Timestamp/Token 报头。 */
    async function sendFrame(type, dto, expected, anonymous) {
        return enqueue(async () => {
            const resp = await fetch(ENDPOINT, {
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
            const resp = await fetch(ENDPOINT, { method: 'POST', headers, body: chunkBytes });
            await checkResponse(resp, T.UPLOAD_CHUNK_RESPONSE);
            return resp.json();
        });
    }

    /** 下载帧：队列只持有到响应头为止，body 在队列外流式读取。 */
    async function openStream(type, dto) {
        return enqueue(async () => {
            const resp = await fetch(ENDPOINT, {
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

    // ---------------- 任务存储（tasks 页跨标签可见） ----------------

    function loadTasks() {
        try { return JSON.parse(store.getItem('lsftp.tasks') || '[]'); } catch (e) { return []; }
    }

    function saveTasks(tasks) {
        store.setItem('lsftp.tasks', JSON.stringify(tasks.slice(-100)));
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
        try {
            // 整文件 SHA-256（WebCrypto 一次性摘要；中间缓冲随即可被 GC）
            const sha = await sha256Hex(await file.arrayBuffer());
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
            updateTask(task.id, { done: offset });
            // File.slice(64KiB) 逐块发送，块级 SHA-256 随块校验
            while (offset < file.size) {
                const chunk = await file.slice(offset, Math.min(offset + CHUNK, file.size)).arrayBuffer();
                const chunkSha = await sha256Hex(chunk);
                const ack = await sendChunk(uploadId, offset, chunk, chunkSha);
                offset = ack.receivedOffset;
                updateTask(task.id, { done: offset });
            }
            const done = await sendFrame(T.UPLOAD_COMPLETE, { uploadId: uploadId }, T.UPLOAD_COMPLETE_RESPONSE);
            if (done.sha256 !== sha || done.size !== file.size) {
                throw new Error('整体 SHA-256 校验失败');
            }
            updateTask(task.id, { status: 'completed', done: file.size });
            toast('上传完成：' + file.name, 'ok');
            return true;
        } catch (e) {
            updateTask(task.id, { status: 'failed', error: e.message || String(e) });
            toast('上传失败：' + file.name + '（' + (e.message || e) + '）', 'err');
            return false;
        }
    }

    async function downloadFile(entry) {
        requireSession();
        const task = addTask(entry.filename, 'download', entry.size);
        try {
            const resp = await openStream(T.FILE_REQUEST, { fileId: entry.fileId, offset: 0 });
            const size = Number(resp.headers.get('LSFTP-File-Size'));
            const expectedSha = resp.headers.get('LSFTP-File-Sha256');
            const filename = decodeURIComponent(resp.headers.get('LSFTP-File-Name') || entry.filename);
            updateTask(task.id, { total: size });
            const reader = resp.body.getReader();
            const parts = [];
            let received = 0;
            for (;;) {
                const result = await reader.read();
                if (result.done) break;
                parts.push(result.value);
                received += result.value.length;
                updateTask(task.id, { done: received });
            }
            if (received !== size) {
                throw new Error('下载不完整：' + received + '/' + size);
            }
            const blob = new Blob(parts);
            const sha = await sha256Hex(await blob.arrayBuffer());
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
            updateTask(task.id, { status: 'completed', done: size });
            toast('下载完成：' + filename, 'ok');
            return true;
        } catch (e) {
            updateTask(task.id, { status: 'failed', error: e.message || String(e) });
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

    function initFilesPage() {
        requireSession();
        initNav();
        const tbody = document.getElementById('file-tbody');
        const input = document.getElementById('upload-input');
        const transferPool = createPool(2);
        let entries = [];

        async function refresh() {
            try {
                const resp = await sendFrame(T.CATALOG_REQUEST, {}, T.CATALOG_RESPONSE);
                entries = resp.files || [];
                render();
            } catch (e) {
                toast('目录加载失败：' + e.message, 'err');
            }
        }

        function render() {
            const total = entries.reduce((s, f) => s + (f.size || 0), 0);
            setStat('stat-count', entries.length);
            setStat('stat-size', formatSize(total));
            if (!entries.length) {
                tbody.innerHTML = emptyRow(5, 'i-inbox', '暂无文件', '点击右上角「上传文件」开始，支持多文件并发上传与断点续传');
                return;
            }
            tbody.innerHTML = entries.map((f, i) => {
                const ic = fileIcon(f.filename);
                return '<tr>' +
                    '<td><div class="cell-file"><span class="file-ico k-' + ic.kind + '">' + ic.svg + '</span>' +
                    '<a class="file-link truncate" data-idx="' + i + '" title="' + escapeHtml(f.filename) + '">' + escapeHtml(f.filename) + '</a></div></td>' +
                    '<td class="num">' + formatSize(f.size) + '</td>' +
                    '<td><div class="cell-hash"><span class="mono truncate" title="' + escapeHtml(f.sha256) + '">' + escapeHtml(f.sha256.slice(0, 16)) + '…</span>' +
                    '<button class="icon-btn" type="button" data-copy="' + escapeHtml(f.sha256) + '" title="复制完整 SHA-256"><svg class="ico"><use href="#i-copy"/></svg></button></div></td>' +
                    '<td class="muted small">' + formatTime(f.createdAt) + '</td>' +
                    '<td><div class="row-actions">' +
                    '<button class="btn ghost" data-download="' + i + '" type="button"><svg class="ico"><use href="#i-download"/></svg>下载</button>' +
                    '<button class="btn danger" data-delete="' + i + '" type="button"><svg class="ico"><use href="#i-trash"/></svg>删除</button>' +
                    '</div></td>' +
                    '</tr>';
            }).join('');
        }

        // ---- 详情抽屉（主从布局） ----
        const drawer = document.getElementById('file-drawer');
        const drawerOverlay = document.getElementById('drawer-overlay');

        function openDrawer(f) {
            const ic = fileIcon(f.filename);
            const icoEl = document.getElementById('detail-ico');
            if (icoEl) { icoEl.className = 'file-ico k-' + ic.kind; icoEl.innerHTML = ic.svg; }
            document.getElementById('detail-name').textContent = f.filename;
            document.getElementById('detail-size').textContent = formatSize(f.size) + '（' + f.size + ' 字节）';
            document.getElementById('detail-sha').textContent = f.sha256;
            document.getElementById('detail-id').textContent = f.fileId;
            document.getElementById('detail-time').textContent = formatTime(f.createdAt);
            drawerOverlay.hidden = false;
            requestAnimationFrame(() => {
                drawerOverlay.classList.add('open');
                drawer.classList.add('open');
            });
        }

        function closeDrawer() {
            drawerOverlay.classList.remove('open');
            drawer.classList.remove('open');
            setTimeout(() => { drawerOverlay.hidden = true; }, 260);
        }
        document.getElementById('drawer-close').addEventListener('click', closeDrawer);
        drawerOverlay.addEventListener('click', closeDrawer);

        // ---- 删除确认弹窗 ----
        const confirmOverlay = document.getElementById('confirm-overlay');
        let pendingDelete = null;

        function askDelete(f) {
            pendingDelete = f;
            document.getElementById('confirm-text').textContent =
                '确定删除「' + f.filename + '」吗？删除后不可恢复。';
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
                refresh();
            } catch (e) {
                toast('删除失败：' + e.message, 'err');
            }
        });

        // ---- 表格事件委托 ----
        tbody.addEventListener('click', ev => {
            const link = ev.target.closest('[data-idx]');
            if (link) { openDrawer(entries[Number(link.dataset.idx)]); return; }
            const downloadBtn = ev.target.closest('[data-download]');
            if (downloadBtn) {
                transferPool(() => downloadFile(entries[Number(downloadBtn.dataset.download)]));
                return;
            }
            const deleteBtn = ev.target.closest('[data-delete]');
            if (deleteBtn) askDelete(entries[Number(deleteBtn.dataset.delete)]);
        });

        // ---- 多文件上传：任务级并发 2，帧级串行 ----
        input.addEventListener('change', async () => {
            const files = Array.from(input.files || []);
            input.value = '';
            if (!files.length) return;
            await Promise.all(files.map(f => transferPool(() => uploadFile(f))));
            refresh();
        });

        document.getElementById('refresh-btn').addEventListener('click', refresh);
        refresh();
    }

    function initTasksPage() {
        requireSession();
        initNav();
        const tbody = document.getElementById('task-tbody');
        let lastJson = '';

        function render() {
            const tasks = loadTasks();
            const running = tasks.filter(t => t.status === 'running').length;
            const done = tasks.filter(t => t.status === 'completed').length;
            const failed = tasks.filter(t => t.status === 'failed').length;
            setStat('task-active', running);
            setStat('task-done', done);
            setStat('task-failed', failed);
            setStat('task-total', tasks.length);
            setStat('chip-all', tasks.length);
            setStat('chip-running', running);
            setStat('chip-completed', done);
            setStat('chip-failed', failed);
            const json = JSON.stringify(tasks);
            if (json === lastJson) return;
            lastJson = json;
            if (!tasks.length) {
                tbody.innerHTML = emptyRow(5, 'i-transfer', '暂无传输任务', '在文件页发起上传或下载后，这里会实时显示分块进度与完整性校验');
                return;
            }
            tbody.innerHTML = tasks.slice().reverse().map(t => {
                const pct = t.total > 0 ? Math.min(100, Math.round(t.done / t.total * 100)) : 0;
                const badge = t.status === 'completed' ? '<span class="badge ok">已完成</span>'
                    : t.status === 'failed' ? '<span class="badge fail">失败</span>'
                    : '<span class="badge run">进行中</span>';
                const fillClass = t.status === 'completed' ? 'done' : t.status === 'failed' ? 'failed' : '';
                const up = t.dir === 'upload';
                const dirHtml = '<span class="dir ' + (up ? 'up' : 'down') + '"><svg class="ico"><use href="#' +
                    (up ? 'i-arrow-up' : 'i-arrow-down') + '"/></svg>' + (up ? '上传' : '下载') + '</span>';
                return '<tr data-status="' + t.status + '">' +
                    '<td><span class="truncate" title="' + escapeHtml(t.name) + '">' + escapeHtml(t.name) + '</span></td>' +
                    '<td>' + dirHtml + '</td>' +
                    '<td><div class="progress"><div class="progress-track">' +
                    '<div class="progress-fill ' + fillClass + '" style="width:' + pct + '%"></div>' +
                    '</div><span class="progress-text">' + pct + '%</span></div></td>' +
                    '<td>' + badge + '</td>' +
                    '<td class="muted small"><span class="truncate" title="' + escapeHtml(t.error || '') + '">' + escapeHtml(t.error || '') + '</span></td>' +
                    '</tr>';
            }).join('');
        }

        render();
        setInterval(render, 500);
        window.addEventListener('storage', render);
        document.getElementById('clear-tasks-btn').addEventListener('click', () => {
            saveTasks([]);
            lastJson = '';
            render();
        });
    }

    function initAuditPage() {
        requireSession();
        initNav();
        const tbody = document.getElementById('audit-tbody');

        async function refresh() {
            try {
                const resp = await fetch('/admin/api/audit', { headers: { 'LSFTP-Token': token() } });
                if (resp.status === 401) {
                    clearSession();
                    location.replace('/login');
                    return;
                }
                if (resp.status === 403) {
                    tbody.innerHTML = emptyRow(6, 'i-lock', '仅管理员可见', '审计日志需要 ADMIN 角色，当前账号无访问权限');
                    return;
                }
                if (!resp.ok) throw new Error('HTTP ' + resp.status);
                const rows = await resp.json();
                if (!rows.length) {
                    tbody.innerHTML = emptyRow(6, 'i-audit', '暂无审计记录', '登录、上传、下载、越权与重放等安全事件都会在此留痕');
                    return;
                }
                tbody.innerHTML = rows.map(r =>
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

        document.getElementById('audit-refresh-btn').addEventListener('click', refresh);
        refresh();
    }

    return {
        sendFrame: sendFrame,
        uploadFile: uploadFile,
        downloadFile: downloadFile,
        initLoginPage: initLoginPage,
        initFilesPage: initFilesPage,
        initTasksPage: initTasksPage,
        initAuditPage: initAuditPage
    };
})();