/*
 * LSFTP Web UI 交互层（纯渲染，不触碰协议逻辑）。
 *
 * 与 lsftp.js 解耦：所有功能按元素存在性守卫，缺失即跳过；表格过滤用 MutationObserver
 * 在每次重渲染后重新应用（任务页每 500ms 重绘也不会丢失过滤态）。事件一律委托到稳定容器。
 */
(function () {
    'use strict';

    function ready(fn) {
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fn);
        else fn();
    }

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
        }, 2600);
    }

    // ---------------- 密码可见性切换 ----------------

    function initPasswordToggles() {
        document.querySelectorAll('[data-toggle]').forEach(btn => {
            const input = document.getElementById(btn.getAttribute('data-toggle'));
            if (!input) return;
            const use = btn.querySelector('use');
            btn.addEventListener('click', () => {
                const show = input.type === 'password';
                input.type = show ? 'text' : 'password';
                btn.setAttribute('aria-pressed', String(show));
                if (use) use.setAttribute('href', show ? '#i-eye-off' : '#i-eye');
                input.focus();
            });
        });
    }

    // ---------------- 注册密码强度计 ----------------

    function initStrengthMeter() {
        const input = document.getElementById('register-password');
        const meter = document.getElementById('pw-strength');
        const text = document.getElementById('pw-strength-text');
        if (!input || !meter || !text) return;
        const labels = ['待输入', '弱', '一般', '良好', '强'];
        function score(pw) {
            if (!pw) return 0;
            let s = 0;
            if (pw.length >= 8) s++;
            if (pw.length >= 12) s++;
            if (/[a-zA-Z]/.test(pw) && /\d/.test(pw)) s++;
            if (/[^A-Za-z0-9]/.test(pw) || (/[a-z]/.test(pw) && /[A-Z]/.test(pw))) s++;
            return Math.max(1, Math.min(4, s));
        }
        function update() {
            const level = score(input.value);
            meter.setAttribute('data-level', String(level));
            text.textContent = '密码强度：' + labels[level];
        }
        input.addEventListener('input', update);
        update();
    }

    // ---------------- 复制到剪贴板（委托：字面值 / 引用元素） ----------------

    function legacyCopy(value) {
        return new Promise((resolve, reject) => {
            try {
                const ta = document.createElement('textarea');
                ta.value = value;
                ta.style.position = 'fixed';
                ta.style.opacity = '0';
                document.body.appendChild(ta);
                ta.select();
                const ok = document.execCommand('copy');
                ta.remove();
                ok ? resolve() : reject(new Error('copy failed'));
            } catch (e) { reject(e); }
        });
    }

    function copyText(value) {
        // clipboard API 存在但被权限策略拒绝时（内嵌浏览器/企业策略/iframe），
        // 仍要回退到 execCommand，而不是直接判失败。
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(value).catch(() => legacyCopy(value));
        }
        return legacyCopy(value);
    }

    function initCopy() {
        document.addEventListener('click', ev => {
            const btn = ev.target.closest('[data-copy], [data-copy-ref]');
            if (!btn) return;
            let value = btn.getAttribute('data-copy');
            if (value == null) {
                const ref = document.getElementById(btn.getAttribute('data-copy-ref'));
                value = ref ? ref.textContent : '';
            }
            if (!value) return;
            copyText(value).then(() => {
                toast('已复制到剪贴板', 'ok');
                const use = btn.querySelector('use');
                if (use) {
                    const prev = use.getAttribute('href');
                    use.setAttribute('href', '#i-check');
                    btn.style.color = 'var(--ok)';
                    setTimeout(() => { use.setAttribute('href', prev); btn.style.color = ''; }, 1200);
                }
            }).catch(() => toast('复制失败，请手动选择文本', 'err'));
        });
    }

    // ---------------- 表格过滤（搜索 / 状态筛选 + 重渲染保持） ----------------

    function dataRows(tbody) {
        return Array.prototype.filter.call(tbody.rows, r => !r.classList.contains('empty-row'));
    }

    function observe(tbody, apply) {
        new MutationObserver(apply).observe(tbody, { childList: true });
    }

    function initFileSearch() {
        const input = document.getElementById('file-search');
        const tbody = document.getElementById('file-tbody');
        const meta = document.getElementById('file-count-meta');
        if (!input || !tbody) return;
        function apply() {
            const q = input.value.trim().toLowerCase();
            const rows = dataRows(tbody);
            let visible = 0;
            rows.forEach(r => {
                const hit = !q || r.textContent.toLowerCase().indexOf(q) !== -1;
                r.style.display = hit ? '' : 'none';
                if (hit) visible++;
            });
            if (meta) {
                meta.textContent = !rows.length ? ''
                    : q ? ('匹配 ' + visible + ' / ' + rows.length + ' 个文件')
                    : ('共 ' + rows.length + ' 个文件');
            }
        }
        input.addEventListener('input', apply);
        observe(tbody, apply);
        apply();
    }

    function initAuditSearch() {
        const input = document.getElementById('audit-search');
        const tbody = document.getElementById('audit-tbody');
        const meta = document.getElementById('audit-count');
        if (!input || !tbody) return;
        function apply() {
            const q = input.value.trim().toLowerCase();
            const rows = dataRows(tbody);
            let visible = 0;
            rows.forEach(r => {
                const hit = !q || r.textContent.toLowerCase().indexOf(q) !== -1;
                r.style.display = hit ? '' : 'none';
                if (hit) visible++;
            });
            if (meta) {
                meta.textContent = !rows.length ? ''
                    : q ? ('匹配 ' + visible + ' / ' + rows.length + ' 条')
                    : ('共 ' + rows.length + ' 条记录');
            }
        }
        input.addEventListener('input', apply);
        observe(tbody, apply);
        apply();
    }

    // 任务筛选已由 LSFTP.initApp() 在渲染传输列表时一并处理（列表不再是 <tbody>），
    // 这里只保留文件 / 审计两张表格的搜索过滤。

    ready(function () {
        initPasswordToggles();
        initStrengthMeter();
        initCopy();
        initFileSearch();
        initAuditSearch();
    });
})();
