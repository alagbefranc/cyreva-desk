/**
 * Signs the manager out after a time without input. The clock and the timer
 * are passed in, so that the rule can be tested without waiting.
 */
export const IDLE_LIMIT_MS = 15 * 60 * 1000;

export interface IdleDeps {
  now: () => number;
  setTimer: (fn: () => void, ms: number) => unknown;
  clearTimer: (handle: unknown) => void;
}

export interface IdleTimer {
  /** Input was seen. */
  touch: () => void;
  stop: () => void;
}

export function startIdleTimer(onIdle: () => void, deps: IdleDeps, limitMs: number = IDLE_LIMIT_MS): IdleTimer {
  let last = deps.now();
  let handle: unknown = null;
  let stopped = false;
  const check = () => {
    if (stopped) return;
    const left = last + limitMs - deps.now();
    if (left <= 0) {
      stopped = true;
      onIdle();
      return;
    }
    // A timer can fire late (a sleeping laptop) but never early: check the clock again.
    handle = deps.setTimer(check, left);
  };
  handle = deps.setTimer(check, limitMs);
  return {
    touch: () => {
      if (!stopped) last = deps.now();
    },
    stop: () => {
      stopped = true;
      deps.clearTimer(handle);
    },
  };
}
