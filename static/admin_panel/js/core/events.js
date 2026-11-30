

const listeners = new Map();
const scopedCleanups = [];
let scoping = false;

export function beginPageScope() {
    scoping = true;
}

export function endPageScope() {
    scoping = false;
    while (scopedCleanups.length > 0) {
        const unsub = scopedCleanups.pop();
        try {
            unsub();
        } catch (err) {
            console.warn('[ap:events:cleanup]', err);
        }
    }
}

export function on(eventName, handler) {
    if (!listeners.has(eventName)) {
        listeners.set(eventName, new Set());
    }
    listeners.get(eventName).add(handler);
    const unsub = () => off(eventName, handler);
    if (scoping) {
        scopedCleanups.push(unsub);
    }
    return unsub;
}

export function off(eventName, handler) {
    const set = listeners.get(eventName);
    if (set) set.delete(handler);
}

export function emit(eventName, detail = {}) {
    const set = listeners.get(eventName);
    if (set) {
        set.forEach((fn) => {
            try {
                fn(detail);
            } catch (err) {
                console.error(`[ap:event:${eventName}]`, err);
            }
        });
    }
    document.dispatchEvent(new CustomEvent(eventName, { detail }));
}
