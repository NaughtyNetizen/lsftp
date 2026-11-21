/*
 * LSFTP Web UI 视觉增强层（纯渲染，绝不触碰协议逻辑）。
 *
 * 与 lsftp.js 解耦：所有功能按元素存在性守卫，缺失即跳过；表格过滤用 MutationObserver
 * 在每次重渲染后重新应用（任务页每 500ms 重绘也不会丢失过滤态）。事件一律委托到稳定容器，
 * 因此对动态生成的行/按钮同样生效。本脚本在 lsftp.js 之后、页面 init 之前加载。
 */
(function () {
    'use strict';

    const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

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

    function copyText(value) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(value);
        }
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
                    btn.style.color = 'var(--green)';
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

    function initTaskFilters() {
        const chips = document.getElementById('task-filters');
        const tbody = document.getElementById('task-tbody');
        const meta = document.getElementById('task-meta');
        if (!chips || !tbody) return;
        let filter = 'all';
        function apply() {
            const rows = dataRows(tbody);
            let visible = 0;
            rows.forEach(r => {
                const hit = filter === 'all' || r.getAttribute('data-status') === filter;
                r.style.display = hit ? '' : 'none';
                if (hit) visible++;
            });
            if (meta) {
                meta.textContent = !rows.length ? ''
                    : filter === 'all' ? ('共 ' + rows.length + ' 个任务')
                    : ('显示 ' + visible + ' / ' + rows.length + ' 个任务');
            }
        }
        chips.addEventListener('click', ev => {
            const chip = ev.target.closest('[data-filter]');
            if (!chip) return;
            filter = chip.getAttribute('data-filter');
            chips.querySelectorAll('.chip').forEach(c => c.classList.toggle('active', c === chip));
            apply();
        });
        observe(tbody, apply);
        apply();
    }

    // ---------------- 抽屉宽度拖拽 ----------------

    function initDrawerResize() {
        const handle = document.getElementById('drawer-resize');
        const drawer = document.getElementById('file-drawer');
        if (!handle || !drawer) return;
        let startX = 0, startW = 0, dragging = false;
        handle.addEventListener('pointerdown', ev => {
            if (window.innerWidth <= 760) return;
            dragging = true;
            startX = ev.clientX;
            startW = drawer.getBoundingClientRect().width;
            handle.setPointerCapture(ev.pointerId);
            document.body.style.userSelect = 'none';
            drawer.style.transition = 'none';
            ev.preventDefault();
        });
        handle.addEventListener('pointermove', ev => {
            if (!dragging) return;
            const max = Math.min(640, Math.round(window.innerWidth * 0.94));
            const w = Math.max(320, Math.min(max, startW + (startX - ev.clientX)));
            drawer.style.width = w + 'px';
        });
        function end(ev) {
            if (!dragging) return;
            dragging = false;
            try { handle.releasePointerCapture(ev.pointerId); } catch (e) { /* 已释放 */ }
            document.body.style.userSelect = '';
            drawer.style.transition = '';
        }
        handle.addEventListener('pointerup', end);
        handle.addEventListener('pointercancel', end);
    }

    // ---------------- 按钮涟漪 ----------------

    function initRipple() {
        if (reduceMotion) return;
        document.addEventListener('click', ev => {
            const btn = ev.target.closest('.btn');
            if (!btn || btn.disabled) return;
            const rect = btn.getBoundingClientRect();
            const size = Math.max(rect.width, rect.height);
            const span = document.createElement('span');
            span.className = 'ripple';
            span.style.width = span.style.height = size + 'px';
            span.style.left = (ev.clientX - rect.left - size / 2) + 'px';
            span.style.top = (ev.clientY - rect.top - size / 2) + 'px';
            btn.appendChild(span);
            setTimeout(() => span.remove(), 620);
        });
    }

    // ---------------- 滚动揭示 ----------------

    function initReveal() {
        const items = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
        if (!items.length) return;
        if (reduceMotion || !('IntersectionObserver' in window)) {
            items.forEach(el => el.classList.add('in'));
            return;
        }
        items.forEach((el, i) => { el.style.transitionDelay = Math.min(i, 5) * 70 + 'ms'; });
        const io = new IntersectionObserver((entries, obs) => {
            entries.forEach(entry => {
                if (entry.isIntersecting) {
                    entry.target.classList.add('in');
                    obs.unobserve(entry.target);
                }
            });
        }, { threshold: 0.08, rootMargin: '0px 0px -40px 0px' });
        items.forEach(el => io.observe(el));
    }

    ready(function () {
        initReveal();
        initPasswordToggles();
        initStrengthMeter();
        initCopy();
        initFileSearch();
        initAuditSearch();
        initTaskFilters();
        initDrawerResize();
        initRipple();
    });
})();