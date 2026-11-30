/**
 * Admin Panel SPA Router
 * Enables zero-refresh navigation and non-AJAX form submissions across all
 * admin_panel pages with full per-page listener, timer, and CSS/JS lifecycle cleanup.
 */

import { closeDrawer } from './drawer.js';
import { beginPageScope, emit, endPageScope } from './events.js';
import { closeModal } from './modal.js';
import { flushDjangoMessages, toast } from './notifications.js';

const origDocAdd = document.addEventListener.bind(document);
const origWinAdd = window.addEventListener.bind(window);
const origSetInterval = window.setInterval.bind(window);
const origSetTimeout = window.setTimeout.bind(window);

let pageScopeCleanups = [];
let scopingDom = false;
let deferredDomReadyCallbacks = [];

let activeController = null;
let progressEl = null;
let progressTimer = null;
let mountPageFn = null;

// Track per-page document/window listeners and timers registered while mounting a page
document.addEventListener = function (type, listener, options) {
    if (scopingDom && typeof listener === 'function') {
        if (type === 'DOMContentLoaded') {
            deferredDomReadyCallbacks.push(listener);
            return;
        }
        pageScopeCleanups.push(() => document.removeEventListener(type, listener, options));
    }
    return origDocAdd(type, listener, options);
};

window.addEventListener = function (type, listener, options) {
    if (scopingDom && typeof listener === 'function') {
        if (type === 'DOMContentLoaded' || type === 'load') {
            deferredDomReadyCallbacks.push(listener);
            return;
        }
        pageScopeCleanups.push(() => window.removeEventListener(type, listener, options));
    }
    return origWinAdd(type, listener, options);
};

window.setInterval = function (fn, delay, ...args) {
    const id = origSetInterval(fn, delay, ...args);
    if (scopingDom) {
        pageScopeCleanups.push(() => window.clearInterval(id));
    }
    return id;
};

window.setTimeout = function (fn, delay, ...args) {
    const id = origSetTimeout(fn, delay, ...args);
    if (scopingDom) {
        pageScopeCleanups.push(() => window.clearTimeout(id));
    }
    return id;
};

function ensureProgressEl() {
    if (progressEl) return progressEl;
    progressEl = document.createElement('div');
    progressEl.id = 'apSpaProgress';
    progressEl.className = 'ap-spa-progress';
    document.body.appendChild(progressEl);
    return progressEl;
}

function startProgress() {
    const bar = ensureProgressEl();
    if (progressTimer) window.clearInterval(progressTimer);
    bar.classList.add('is-visible');
    bar.style.width = '20%';
    let w = 20;
    progressTimer = origSetInterval(() => {
        w = Math.min(88, w + Math.max(2, (90 - w) * 0.2));
        bar.style.width = `${w}%`;
    }, 110);
    document.querySelector('.ap-main')?.classList.add('ap-spa-loading');
}

function finishProgress() {
    if (progressTimer) {
        window.clearInterval(progressTimer);
        progressTimer = null;
    }
    const bar = ensureProgressEl();
    bar.style.width = '100%';
    origSetTimeout(() => {
        bar.classList.remove('is-visible');
        origSetTimeout(() => {
            bar.style.width = '0%';
        }, 200);
    }, 120);
    document.querySelector('.ap-main')?.classList.remove('ap-spa-loading');
}

export function isAdminSpaUrl(rawUrl) {
    if (!rawUrl) return false;
    const trimmed = rawUrl.trim();
    if (!trimmed || trimmed.startsWith('#') || /^(mailto:|tel:|javascript:|blob:|data:)/i.test(trimmed)) {
        return false;
    }
    let parsed;
    try {
        parsed = new URL(trimmed, window.location.href);
    } catch (_) {
        return false;
    }
    if (parsed.origin !== window.location.origin) return false;
    // Only handle URLs inside /admin-panel/ (handles optional language prefix too)
    if (!/^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?admin-panel(?:\/|$)/i.test(parsed.pathname)) {
        return false;
    }
    // Same-page hash-only anchor jump uses native scrolling
    if (
        parsed.pathname === window.location.pathname &&
        parsed.search === window.location.search &&
        parsed.hash
    ) {
        return false;
    }
    return true;
}

function cleanupCurrentPage() {
    emit('ap:page:unload', { page: document.body.dataset.page || '' });
    endPageScope();
    while (pageScopeCleanups.length > 0) {
        const fn = pageScopeCleanups.pop();
        try {
            fn();
        } catch (err) {
            console.warn('[ap:router:cleanup]', err);
        }
    }
    deferredDomReadyCallbacks = [];
}

function closeOpenOverlays() {
    document.querySelectorAll('.ap-modal.open').forEach((el) => closeModal(el));
    document.querySelectorAll('.ap-drawer.open').forEach((el) => closeDrawer(el));
    document.querySelectorAll('.ap-dropdown.open').forEach((el) => el.classList.remove('open'));
    document.getElementById('apLayout')?.classList.remove('sidebar-open');
}

function syncHeadExtraCss(doc) {
    const curBoundary = document.head.querySelector('meta[name="ap-extra-css-boundary"]');
    const newBoundary = doc.head.querySelector('meta[name="ap-extra-css-boundary"]');
    if (!curBoundary) return;

    while (curBoundary.nextSibling) {
        curBoundary.nextSibling.remove();
    }
    if (!newBoundary) return;

    let node = newBoundary.nextSibling;
    while (node) {
        const next = node.nextSibling;
        if (node.nodeType === Node.ELEMENT_NODE) {
            document.head.appendChild(node.cloneNode(true));
        }
        node = next;
    }
}

function syncSidebarAndCsrf(doc, finalUrl) {
    let targetPath = window.location.pathname;
    try {
        targetPath = new URL(finalUrl, window.location.href).pathname;
    } catch (_) {}

    // Sync active nav link + badges cleanly without resetting sidebar scroll position
    const newSidebarLinks = new Map();
    doc.querySelectorAll('.ap-sidebar .ap-nav-link[href]').forEach((a) => {
        try {
            const p = new URL(a.getAttribute('href'), window.location.href).pathname;
            newSidebarLinks.set(p, a);
        } catch (_) {}
    });

    document.querySelectorAll('.ap-sidebar .ap-nav-link[href]').forEach((link) => {
        try {
            const p = new URL(link.getAttribute('href'), window.location.href).pathname;
            const counterpart = newSidebarLinks.get(p);
            if (counterpart) {
                link.classList.toggle('active', counterpart.classList.contains('active'));
                const curBadge = link.querySelector('.ap-badge, .ap-nav-badge');
                const newBadge = counterpart.querySelector('.ap-badge, .ap-nav-badge');
                if (curBadge && newBadge) {
                    curBadge.innerHTML = newBadge.innerHTML;
                    curBadge.className = newBadge.className;
                } else if (curBadge && !newBadge) {
                    curBadge.remove();
                } else if (!curBadge && newBadge) {
                    link.appendChild(newBadge.cloneNode(true));
                }
            } else {
                link.classList.toggle('active', p === targetPath);
            }
        } catch (_) {}
    });

    // Update CSRF tokens across header/shell controls if a new token was rendered
    const newToken = doc.querySelector('input[name="csrfmiddlewaretoken"]')?.value || '';
    if (newToken) {
        document.querySelectorAll('input[name="csrfmiddlewaretoken"]').forEach((inp) => {
            inp.value = newToken;
        });
    }
}

function isLoadedExternalScript(src) {
    try {
        const abs = new URL(src, window.location.href).href;
        return Array.from(document.scripts).some((s) => s.src === abs);
    } catch (_) {
        return false;
    }
}

function isExecutableScript(scriptEl) {
    const type = (scriptEl.getAttribute('type') || '').trim().toLowerCase();
    return !type || type === 'text/javascript' || type === 'application/javascript' || type === 'module';
}

async function runExtraJs(doc) {
    const curExtra = document.getElementById('apExtraJs');
    const curContainer = document.querySelector('.ap-main > .ap-container');
    const newExtra = doc.getElementById('apExtraJs');
    if (!curExtra) return;

    curExtra.innerHTML = '';

    const containerScripts = curContainer
        ? Array.from(curContainer.querySelectorAll('script')).filter(isExecutableScript)
        : [];
    const extraScripts = newExtra
        ? Array.from(newExtra.querySelectorAll('script')).filter(isExecutableScript)
        : [];
    const scripts = containerScripts.concat(extraScripts);

    for (const oldScript of scripts) {
        const src = oldScript.getAttribute('src');
        if (oldScript.parentNode && curContainer && curContainer.contains(oldScript)) {
            oldScript.remove();
        }
        if (src) {
            if (isLoadedExternalScript(src)) continue;
            await new Promise((resolve) => {
                const s = document.createElement('script');
                for (const attr of oldScript.attributes) {
                    s.setAttribute(attr.name, attr.value);
                }
                s.onload = () => resolve();
                s.onerror = () => resolve();
                curExtra.appendChild(s);
            });
        } else {
            const code = oldScript.textContent || '';
            if (!code.trim()) continue;
            const s = document.createElement('script');
            if (oldScript.type) s.type = oldScript.type;
            s.textContent = oldScript.type === 'module' ? code : `{\n${code}\n}`;
            curExtra.appendChild(s);
        }
    }
}

export function mountWithScope(pageName, extraScriptsDoc = null) {
    beginPageScope();
    scopingDom = true;
    deferredDomReadyCallbacks = [];

    const finish = async () => {
        try {
            if (typeof mountPageFn === 'function') {
                mountPageFn(pageName);
            }
            if (extraScriptsDoc) {
                await runExtraJs(extraScriptsDoc);
            }
            const cbs = deferredDomReadyCallbacks.slice();
            deferredDomReadyCallbacks = [];
            for (const cb of cbs) {
                try {
                    cb.call(document, new Event('DOMContentLoaded'));
                } catch (err) {
                    console.error('[ap:router:domready]', err);
                }
            }
        } finally {
            scopingDom = false;
        }
    };

    return finish();
}

function saveCurrentScroll() {
    try {
        const nextState = Object.assign({}, history.state || {}, {
            __apSpa: true,
            scrollX: window.scrollX || 0,
            scrollY: window.scrollY || 0,
        });
        history.replaceState(nextState, '', window.location.href);
    } catch (_) {}
}

async function applyAdminResponse(htmlText, finalUrl, options) {
    const parser = new DOMParser();
    const doc = parser.parseFromString(htmlText, 'text/html');
    const newContainer = doc.querySelector('.ap-main > .ap-container');
    const curContainer = document.querySelector('.ap-main > .ap-container');

    if (!newContainer || !curContainer) {
        if (options.method === 'GET') {
            window.location.assign(finalUrl);
        } else {
            document.open();
            document.write(htmlText);
            document.close();
        }
        return;
    }

    closeOpenOverlays();
    cleanupCurrentPage();

    if (doc.title) {
        document.title = doc.title;
    }

    const nextPageName = doc.body?.dataset?.page || '';
    document.body.dataset.page = nextPageName;

    syncHeadExtraCss(doc);

    const newBreadcrumbs = doc.querySelector('.ap-breadcrumbs');
    const curBreadcrumbs = document.querySelector('.ap-breadcrumbs');
    if (curBreadcrumbs && newBreadcrumbs) {
        curBreadcrumbs.innerHTML = newBreadcrumbs.innerHTML;
    }

    curContainer.innerHTML = newContainer.innerHTML;
    syncSidebarAndCsrf(doc, finalUrl);

    if (!options.isPopstate) {
        const stateObj = { __apSpa: true, scrollX: 0, scrollY: 0 };
        if (options.replace) {
            history.replaceState(stateObj, '', finalUrl);
        } else {
            history.pushState(stateObj, '', finalUrl);
        }
    }

    flushDjangoMessages();
    await mountWithScope(nextPageName, doc);

    if (options.isPopstate && options.popState && typeof options.popState.scrollY === 'number') {
        window.scrollTo({ left: options.popState.scrollX || 0, top: options.popState.scrollY, behavior: 'instant' });
    } else {
        let hash = '';
        try {
            hash = new URL(finalUrl, window.location.href).hash || '';
        } catch (_) {}
        const target = hash ? (document.getElementById(hash.slice(1)) || document.querySelector(hash)) : null;
        if (target) {
            target.scrollIntoView({ behavior: 'instant' });
        } else {
            window.scrollTo({ left: 0, top: 0, behavior: 'instant' });
        }
    }

    emit('ap:page:loaded', { page: nextPageName, url: finalUrl });
}

export async function navigate(url, options = {}) {
    const opts = Object.assign({ method: 'GET', body: null, replace: false, isPopstate: false, popState: null }, options);

    if (opts.method === 'GET' && !isAdminSpaUrl(url)) {
        window.location.assign(url);
        return;
    }

    if (!opts.isPopstate) {
        saveCurrentScroll();
    }

    if (activeController) {
        activeController.abort();
    }
    activeController = new AbortController();
    startProgress();

    try {
        const fetchOpts = {
            method: opts.method,
            headers: {
                'X-Ta3alm-SPA': '1',
                'Accept': 'text/html,application/xhtml+xml',
            },
            credentials: 'same-origin',
            redirect: 'follow',
            signal: activeController.signal,
        };

        if (opts.method !== 'GET' && opts.body) {
            fetchOpts.body = opts.body;
        }

        const res = await fetch(url, fetchOpts);
        const finalUrl = res.url || url;

        if (!isAdminSpaUrl(finalUrl)) {
            window.location.assign(finalUrl);
            return;
        }

        const contentType = (res.headers.get('Content-Type') || '').toLowerCase();
        if (!contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
            window.location.assign(finalUrl);
            return;
        }

        const htmlText = await res.text();
        await applyAdminResponse(htmlText, finalUrl, opts);
    } catch (err) {
        if (err && err.name === 'AbortError') return;
        console.error('[ap:router]', err);
        toast.error('تعذر تحميل الصفحة. جاري المحاولة بالفتح المباشر.');
        if (opts.method === 'GET') {
            window.location.assign(url);
        }
    } finally {
        activeController = null;
        finishProgress();
    }
}

export function initRouter({ mountPage }) {
    mountPageFn = mountPage;

    origDocAdd('click', (event) => {
        if (event.defaultPrevented || event.button !== 0) return;
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;

        const anchor = event.target.closest('a[href]');
        if (!anchor) return;
        if (anchor.hasAttribute('data-no-spa') || anchor.closest('[data-no-spa]')) return;
        if (anchor.hasAttribute('download')) return;
        const target = (anchor.getAttribute('target') || '').trim().toLowerCase();
        if (target && target !== '_self') return;
        if (anchor.hasAttribute('data-modal-open') || anchor.hasAttribute('data-drawer-open')) return;

        if (!isAdminSpaUrl(anchor.getAttribute('href'))) return;

        event.preventDefault();
        navigate(anchor.href, { method: 'GET' });
    });

    // Handle standard non-AJAX forms inside admin container (e.g., platform_controls.html)
    origDocAdd('submit', (event) => {
        const form = event.target;
        if (!form || form.tagName !== 'FORM') return;
        if (event.defaultPrevented) return;
        if (!form.closest('.ap-container')) return;
        if (form.hasAttribute('data-no-spa') || form.closest('[data-no-spa]')) return;
        if (form.hasAttribute('data-ajax-form') || form.hasAttribute('data-live-filter-form')) return;

        const target = (form.getAttribute('target') || '').trim().toLowerCase();
        if (target && target !== '_self') return;

        const rawAction = form.getAttribute('action') || window.location.href;
        let actionUrl;
        try {
            actionUrl = new URL(rawAction, window.location.href);
        } catch (_) {
            return;
        }
        if (!/^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?admin-panel(?:\/|$)/i.test(actionUrl.pathname) || actionUrl.origin !== window.location.origin) {
            return;
        }

        const method = (form.getAttribute('method') || 'GET').toUpperCase();
        const submitter = event.submitter || null;
        const formData = new FormData(form);
        if (submitter && submitter.name && !formData.has(submitter.name)) {
            formData.append(submitter.name, submitter.value || '');
        }

        event.preventDefault();

        if (method === 'GET') {
            const params = new URLSearchParams();
            for (const [k, v] of formData.entries()) {
                if (typeof v === 'string') params.append(k, v);
            }
            actionUrl.search = params.toString();
            navigate(actionUrl.href, { method: 'GET' });
        } else {
            if (submitter) submitter.disabled = true;
            navigate(actionUrl.href, { method: 'POST', body: formData }).finally(() => {
                if (submitter && document.contains(submitter)) {
                    submitter.disabled = false;
                }
            });
        }
    });

    origWinAdd('popstate', (event) => {
        // Respect internal thread-switch popstate pushed by support-chat page
        if (document.body.dataset.page === 'support-chat' && event.state && 'threadId' in event.state) {
            return;
        }
        if (!isAdminSpaUrl(window.location.href)) {
            window.location.reload();
            return;
        }
        navigate(window.location.href, {
            method: 'GET',
            isPopstate: true,
            popState: event.state,
        });
    });

    if (!history.state || (!history.state.__apSpa && !('threadId' in history.state))) {
        try {
            history.replaceState({ __apSpa: true, scrollX: window.scrollX || 0, scrollY: window.scrollY || 0 }, '', window.location.href);
        } catch (_) {}
    }

    // Scope the initially rendered page so navigating away cleans up its timers and listeners too
    const initialPage = document.body.dataset.page || '';
    mountWithScope(initialPage, null);
}
