/**
 * Ta3alm Platform SPA Navigation Engine
 * Provides zero-refresh page navigation and form submission across all templates
 * extending base.html while safely falling back to full browser loads for
 * auth, payments, OAuth, binary downloads, exams, and protected video playback.
 */
(function () {
    'use strict';

    if (window.__ta3almSpaInitialized) return;
    window.__ta3almSpaInitialized = true;

    const MAIN_SELECTOR = '#ta3almSpaMain';
    const SCRIPTS_SELECTOR = '#ta3almPageScripts';
    const CSRF_META_SELECTOR = 'meta[name="csrf-token"]';

    const EXCLUDED_PATH_PATTERNS = [
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?admin(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?admin-panel(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?accounts(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?complete-profile(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?complete-gender(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?manual-signup(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?verify-email(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?i18n\/setlang(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?paymob(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?oauth-connect(?:\/|$)/i,
        /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?oauth2callback(?:\/|$)/i,
        /\/take(?:\/|$)/i,
        /\/watch(?:\/|$)/i,
        /\/package\/\d+\/lecture\/\d+(?:\/|$)/i,
    ];

    const origDocAdd = document.addEventListener.bind(document);
    const origWinAdd = window.addEventListener.bind(window);
    const origSetInterval = window.setInterval.bind(window);
    const origSetTimeout = window.setTimeout.bind(window);

    let pageCleanups = [];
    let isScoping = false;
    let deferredReadyCallbacks = [];
    let activeController = null;
    let progressEl = null;
    let progressTimer = null;

    document.addEventListener = function (type, listener, options) {
        if (isScoping && typeof listener === 'function') {
            if (type === 'DOMContentLoaded') {
                deferredReadyCallbacks.push(listener);
                return;
            }
            pageCleanups.push(() => document.removeEventListener(type, listener, options));
        }
        return origDocAdd(type, listener, options);
    };

    window.addEventListener = function (type, listener, options) {
        if (isScoping && typeof listener === 'function') {
            if (type === 'DOMContentLoaded' || type === 'load') {
                deferredReadyCallbacks.push(listener);
                return;
            }
            pageCleanups.push(() => window.removeEventListener(type, listener, options));
        }
        return origWinAdd(type, listener, options);
    };

    window.setInterval = function (fn, delay, ...args) {
        const id = origSetInterval(fn, delay, ...args);
        if (isScoping) {
            pageCleanups.push(() => window.clearInterval(id));
        }
        return id;
    };

    window.setTimeout = function (fn, delay, ...args) {
        const id = origSetTimeout(fn, delay, ...args);
        if (isScoping) {
            pageCleanups.push(() => window.clearTimeout(id));
        }
        return id;
    };

    function ensureProgressBar() {
        if (progressEl) return progressEl;
        const style = document.createElement('style');
        style.textContent = `
            #ta3almSpaProgress {
                position: fixed;
                top: 0;
                left: 0;
                height: 3px;
                width: 0%;
                background: linear-gradient(90deg, #0d6efd, #3b82f6, #06b6d4);
                z-index: 99999;
                pointer-events: none;
                opacity: 0;
                transition: width 0.25s ease, opacity 0.2s ease;
            }
            #ta3almSpaMain.ta3alm-spa-loading {
                opacity: 0.72;
                transition: opacity 0.15s ease;
            }
        `;
        document.head.appendChild(style);
        progressEl = document.createElement('div');
        progressEl.id = 'ta3almSpaProgress';
        document.body.appendChild(progressEl);
        return progressEl;
    }

    function startProgress() {
        const bar = ensureProgressBar();
        if (progressTimer) window.clearInterval(progressTimer);
        bar.style.opacity = '1';
        bar.style.width = '18%';
        let width = 18;
        progressTimer = origSetInterval(() => {
            width = Math.min(88, width + Math.max(2, (90 - width) * 0.18));
            bar.style.width = width + '%';
        }, 120);
        const main = document.querySelector(MAIN_SELECTOR);
        if (main) main.classList.add('ta3alm-spa-loading');
    }

    function finishProgress() {
        if (progressTimer) {
            window.clearInterval(progressTimer);
            progressTimer = null;
        }
        const bar = ensureProgressBar();
        bar.style.width = '100%';
        origSetTimeout(() => {
            bar.style.opacity = '0';
            origSetTimeout(() => {
                bar.style.width = '0%';
            }, 220);
        }, 140);
        const main = document.querySelector(MAIN_SELECTOR);
        if (main) main.classList.remove('ta3alm-spa-loading');
    }

    function isPathExcluded(pathname) {
        return EXCLUDED_PATH_PATTERNS.some((rx) => rx.test(pathname));
    }

    function isNavigableUrl(rawUrl) {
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
        if (isPathExcluded(parsed.pathname)) return false;

        // Same-page hash-only jump should use native anchor scrolling
        if (
            parsed.pathname === window.location.pathname &&
            parsed.search === window.location.search &&
            parsed.hash
        ) {
            return false;
        }
        return true;
    }

    function shouldHandleLink(anchor, event) {
        if (!anchor) return false;
        if (event.defaultPrevented || event.button !== 0) return false;
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return false;
        if (anchor.hasAttribute('data-no-spa') || anchor.closest('[data-no-spa]')) return false;
        if (anchor.hasAttribute('download')) return false;
        const target = (anchor.getAttribute('target') || '').trim().toLowerCase();
        if (target && target !== '_self') return false;
        if (anchor.hasAttribute('data-bs-toggle') || anchor.hasAttribute('data-bs-dismiss')) return false;
        return isNavigableUrl(anchor.getAttribute('href'));
    }

    function closeOpenBootstrapOverlays() {
        if (window.bootstrap) {
            document.querySelectorAll('.modal.show').forEach((el) => {
                try {
                    window.bootstrap.Modal.getOrCreateInstance(el).hide();
                } catch (_) {}
            });
            document.querySelectorAll('.offcanvas.show').forEach((el) => {
                try {
                    window.bootstrap.Offcanvas.getOrCreateInstance(el).hide();
                } catch (_) {}
            });
        }
        document.querySelectorAll('.modal-backdrop, .offcanvas-backdrop').forEach((el) => el.remove());
        document.body.classList.remove('modal-open');
        document.body.style.removeProperty('overflow');
        document.body.style.removeProperty('padding-right');
    }

    function cleanupPageScope() {
        document.dispatchEvent(new CustomEvent('ta3alm:spa:before-unload'));
        while (pageCleanups.length > 0) {
            const fn = pageCleanups.pop();
            try {
                fn();
            } catch (err) {
                console.warn('[spa_engine cleanup]', err);
            }
        }
        deferredReadyCallbacks = [];
    }

    function syncCsrfAndShell(doc, finalUrl) {
        const nextMeta = doc.querySelector(CSRF_META_SELECTOR);
        const inputToken = doc.querySelector('input[name="csrfmiddlewaretoken"]');
        const freshToken = (nextMeta && nextMeta.getAttribute('content')) || (inputToken && inputToken.value) || '';

        if (freshToken) {
            const curMeta = document.querySelector(CSRF_META_SELECTOR);
            if (curMeta) curMeta.setAttribute('content', freshToken);
            document.querySelectorAll('input[name="csrfmiddlewaretoken"]').forEach((inp) => {
                inp.value = freshToken;
            });
        }

        // Update set_language next hidden input so language switch keeps current SPA route
        try {
            const parsed = new URL(finalUrl, window.location.href);
            const fullPath = parsed.pathname + parsed.search;
            document.querySelectorAll('form[action*="setlang"] input[name="next"], form[action*="set_language"] input[name="next"]').forEach((inp) => {
                inp.value = fullPath;
            });

            // Sync active links in navbar and sidebar
            document.querySelectorAll('.navbar .nav-link, #sidebarMenu .nav-link').forEach((link) => {
                const href = link.getAttribute('href');
                if (!href || href.startsWith('#')) return;
                try {
                    const linkUrl = new URL(href, window.location.href);
                    if (linkUrl.origin === parsed.origin) {
                        link.classList.toggle('active', linkUrl.pathname === parsed.pathname);
                    }
                } catch (_) {}
            });
        } catch (_) {}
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

    async function executePageScripts(doc) {
        const container = document.querySelector(SCRIPTS_SELECTOR);
        const curMain = document.querySelector(MAIN_SELECTOR);
        const newContainer = doc.querySelector(SCRIPTS_SELECTOR);
        if (!container) return;

        container.innerHTML = '';

        const mainScripts = curMain ? Array.from(curMain.querySelectorAll('script')).filter(isExecutableScript) : [];
        const extraScripts = newContainer ? Array.from(newContainer.querySelectorAll('script')).filter(isExecutableScript) : [];
        const scriptNodes = mainScripts.concat(extraScripts);

        isScoping = true;
        deferredReadyCallbacks = [];

        try {
            for (const oldScript of scriptNodes) {
                const src = oldScript.getAttribute('src');
                if (oldScript.parentNode && curMain && curMain.contains(oldScript)) {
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
                        container.appendChild(s);
                    });
                } else {
                    const code = oldScript.textContent || '';
                    if (!code.trim()) continue;
                    const s = document.createElement('script');
                    if (oldScript.type) s.type = oldScript.type;
                    const isModule = oldScript.type === 'module';
                    // Scope non-module scripts in a block so top-level const/let never collide on revisit
                    s.textContent = isModule ? code : `{\n${code}\n}`;
                    container.appendChild(s);
                }
            }

            const readyCbs = deferredReadyCallbacks.slice();
            deferredReadyCallbacks = [];
            for (const cb of readyCbs) {
                try {
                    cb.call(document, new Event('DOMContentLoaded'));
                } catch (err) {
                    console.error('[spa_engine page callback]', err);
                }
            }
        } finally {
            isScoping = false;
        }
    }

    function saveCurrentScroll() {
        try {
            const prevState = Object.assign({}, history.state || {}, {
                __ta3almSpa: true,
                scrollX: window.scrollX || 0,
                scrollY: window.scrollY || 0,
            });
            history.replaceState(prevState, '', window.location.href);
        } catch (_) {}
    }

    function restoreScroll(state, hash) {
        if (hash) {
            const target = document.getElementById(hash.slice(1)) || document.querySelector(hash);
            if (target) {
                target.scrollIntoView({ behavior: 'instant' });
                return;
            }
        }
        if (state && typeof state.scrollY === 'number') {
            window.scrollTo({ left: state.scrollX || 0, top: state.scrollY, behavior: 'instant' });
        } else {
            window.scrollTo({ left: 0, top: 0, behavior: 'instant' });
        }
    }

    async function applyHtmlResponse(htmlText, finalUrl, options) {
        const parser = new DOMParser();
        const doc = parser.parseFromString(htmlText, 'text/html');
        const newMain = doc.querySelector(MAIN_SELECTOR);
        const curMain = document.querySelector(MAIN_SELECTOR);

        // If target response doesn't use the base.html SPA shell, perform full navigation
        if (!newMain || !curMain) {
            if (options.method === 'GET') {
                window.location.assign(finalUrl);
            } else {
                document.open();
                document.write(htmlText);
                document.close();
            }
            return;
        }

        closeOpenBootstrapOverlays();
        cleanupPageScope();

        if (doc.title) {
            document.title = doc.title;
        }

        curMain.innerHTML = newMain.innerHTML;
        syncCsrfAndShell(doc, finalUrl);

        if (!options.isPopstate) {
            const stateObj = { __ta3almSpa: true, scrollX: 0, scrollY: 0 };
            if (options.replace) {
                history.replaceState(stateObj, '', finalUrl);
            } else {
                history.pushState(stateObj, '', finalUrl);
            }
        }

        await executePageScripts(doc);

        let parsedHash = '';
        try {
            parsedHash = new URL(finalUrl, window.location.href).hash || '';
        } catch (_) {}

        restoreScroll(options.isPopstate ? options.popState : null, options.isPopstate ? '' : parsedHash);
        document.dispatchEvent(new CustomEvent('ta3alm:spa:loaded', { detail: { url: finalUrl } }));
    }

    async function navigate(url, options = {}) {
        const opts = Object.assign({ method: 'GET', body: null, replace: false, isPopstate: false, popState: null }, options);

        if (opts.method === 'GET' && !isNavigableUrl(url)) {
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

            let finalParsed;
            try {
                finalParsed = new URL(finalUrl, window.location.href);
            } catch (_) {
                window.location.assign(url);
                return;
            }

            // If server redirected outside SPA scope or another origin
            if (finalParsed.origin !== window.location.origin || isPathExcluded(finalParsed.pathname)) {
                window.location.assign(finalUrl);
                return;
            }

            const contentType = (res.headers.get('Content-Type') || '').toLowerCase();
            if (!contentType.includes('text/html') && !contentType.includes('application/xhtml+xml')) {
                window.location.assign(finalUrl);
                return;
            }

            const htmlText = await res.text();
            await applyHtmlResponse(htmlText, finalParsed.href, opts);
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            console.error('[spa_engine navigate]', err);
            if (opts.method === 'GET') {
                window.location.assign(url);
            }
        } finally {
            activeController = null;
            finishProgress();
        }
    }

    // Intercept link clicks
    origDocAdd('click', (event) => {
        const anchor = event.target.closest('a[href]');
        if (!shouldHandleLink(anchor, event)) return;
        event.preventDefault();
        navigate(anchor.href, { method: 'GET' });
    });

    // Intercept standard form submissions
    origDocAdd('submit', (event) => {
        const form = event.target;
        if (!form || form.tagName !== 'FORM') return;
        if (event.defaultPrevented) return;
        if (form.hasAttribute('data-no-spa') || form.closest('[data-no-spa]')) return;
        if (form.hasAttribute('data-ajax-form')) return;

        const target = (form.getAttribute('target') || '').trim().toLowerCase();
        if (target && target !== '_self') return;

        const rawAction = form.getAttribute('action') || window.location.href;
        let actionUrl;
        try {
            actionUrl = new URL(rawAction, window.location.href);
        } catch (_) {
            return;
        }
        if (actionUrl.origin !== window.location.origin || isPathExcluded(actionUrl.pathname)) {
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
            // Ensure disabled submit button visual feedback without permanently mutating on back
            if (submitter) submitter.disabled = true;
            navigate(actionUrl.href, { method: 'POST', body: formData }).finally(() => {
                if (submitter && document.contains(submitter)) {
                    submitter.disabled = false;
                }
            });
        }
    });

    // Browser Back/Forward support
    origWinAdd('popstate', (event) => {
        if (!isNavigableUrl(window.location.href)) {
            window.location.reload();
            return;
        }
        navigate(window.location.href, {
            method: 'GET',
            isPopstate: true,
            popState: event.state,
        });
    });

    // Initialize current history state so back navigation can restore initial scroll
    if (!history.state || !history.state.__ta3almSpa) {
        try {
            history.replaceState({ __ta3almSpa: true, scrollX: window.scrollX || 0, scrollY: window.scrollY || 0 }, '', window.location.href);
        } catch (_) {}
    }

    window.Ta3almSPA = {
        navigate,
        reload: () => navigate(window.location.href, { method: 'GET', replace: true }),
    };
})();
