// SPDX-License-Identifier: MPL-2.0

export interface ClientPoint {
  x: number;
  y: number;
}

export interface RectBounds {
  left: number;
  right: number;
  top: number;
  bottom: number;
}

/**
 * Returns true when (clientX, clientY) lies strictly outside the given bounding box
 * (i.e. on a modal <dialog>'s ::backdrop area rather than its surface).
 */
export function isPointOutsideRect(clientX: number, clientY: number, rect: RectBounds): boolean {
  return clientX < rect.left || clientX > rect.right || clientY < rect.top || clientY > rect.bottom;
}

/**
 * Reports whether the current browser implements native <dialog closedby="any"> light-dismiss.
 */
export function supportsDialogClosedBy(): boolean {
  return typeof HTMLDialogElement !== "undefined" && "closedBy" in HTMLDialogElement.prototype;
}

/**
 * Installs a one-shot capture-phase click suppressor on window to prevent ghost click-through
 * onto underlying controls after dismissing a modal, bottom sheet, drawer, or popover via
 * pointerdown/pointerup (including native Chromium <dialog closedby="any"> light-dismiss,
 * which closes during pointerup before the trailing click event is dispatched).
 *
 * The listener removes itself immediately after swallowing the matching trailing click or
 * after windowMs elapses so subsequent intentional taps are never blocked.
 */
export function swallowNextClickAfterDismiss(
  clientX: number,
  clientY: number,
  windowMs = 450,
  targetWindow: Pick<Window, "addEventListener" | "removeEventListener" | "setTimeout" | "clearTimeout"> | undefined = typeof window !== "undefined"
    ? window
    : undefined,
): () => void {
  if (!targetWindow) return () => {};
  const startedAt = Date.now();
  let active = true;
  let timer = 0;

  const cleanup = () => {
    if (!active) return;
    active = false;
    targetWindow.removeEventListener("click", onClick, true);
    targetWindow.clearTimeout(timer);
  };

  const onClick = (ev: Event) => {
    if (!active) return;
    const elapsed = Date.now() - startedAt;
    if (elapsed > windowMs) {
      cleanup();
      return;
    }
    const me = ev as MouseEvent;
    const isSyntheticZero = me.clientX === 0 && me.clientY === 0;
    const dx = Math.abs((me.clientX ?? 0) - clientX);
    const dy = Math.abs((me.clientY ?? 0) - clientY);
    if (isSyntheticZero || (dx <= 48 && dy <= 48)) {
      ev.preventDefault();
      ev.stopPropagation();
      if (typeof ev.stopImmediatePropagation === "function") {
        ev.stopImmediatePropagation();
      }
      cleanup();
    }
  };

  targetWindow.addEventListener("click", onClick, true);
  timer = targetWindow.setTimeout(cleanup, windowMs);
  return cleanup;
}
