// SPDX-License-Identifier: MPL-2.0

import { resolvePortalContainer, useLayer, type DismissReason } from "@crackrammer/prism-design-react";
import { useEffect, useLayoutEffect, useRef, type RefObject } from "react";
import { swallowNextClickAfterDismiss, type ClientPoint } from "../../lib/overlayDismiss.ts";

// Sheets are siblings of the shell so they stay outside cached/inert tab panes.
export function portalRoot() {
  return document.querySelector<HTMLElement>(".prismray-ui[data-pd-root]") ?? document.body;
}

// WebView 134 can cancel the parent during a nested sheet's touch dismissal,
// crashing the renderer before pointerup. Both dialogs must use the existing
// backdrop click fallback in the Android shell. Keep native dismissal on web.
export function dialogClosedBy() {
  const android = typeof window !== "undefined" && window.PrismRayAndroid?.isAndroid?.();
  return android ? "closerequest" : "any";
}

// Keep native showModal, accessible names, focus policy and WebView backdrop handling.
export function useDialogLayer(
  open: boolean,
  panel: RefObject<HTMLDialogElement | null>,
  outside: RefObject<ClientPoint | null>,
  onClose: () => void,
) {
  // Some sheets unmount instead of calling dialog.close(). In that case
  // showModal cannot return focus to the original trigger on its own.
  useLayoutEffect(() => {
    if (!open) return;
    const trigger = document.activeElement;
    return () => {
      queueMicrotask(() => {
        if (document.activeElement === document.body && trigger instanceof HTMLElement && trigger.isConnected) {
          trigger.focus({ preventScroll: true });
        }
      });
    };
  }, [open]);
  useLayer({
    open,
    panel,
    modal: true,
    onDismiss() {
      const point = outside.current;
      outside.current = null;
      if (point) swallowNextClickAfterDismiss(point.x, point.y);
      onClose();
    },
  });
}

export function usePickerLayer(
  open: boolean,
  mobile: boolean,
  anchor: RefObject<HTMLButtonElement | null>,
  panel: RefObject<HTMLDivElement | null>,
  onDismiss: (reason: DismissReason) => void,
  reposition: () => void,
  triggerGroup?: RefObject<HTMLElement | null>,
) {
  const sheetWasOpen = useRef(false);
  useEffect(() => {
    // Sheets unmount on close, before the browser can restore native focus.
    if (sheetWasOpen.current && (!open || !mobile)) {
      anchor.current?.focus({ preventScroll: true });
    }
    sheetWasOpen.current = open && mobile;
  }, [open, mobile, anchor]);

  const host = open && !mobile && anchor.current ? resolvePortalContainer(anchor.current) : null;
  useLayer({
    open: !!host,
    // A sibling clear button is part of the trigger, but focus belongs to the button.
    anchor: triggerGroup ?? anchor,
    panel,
    restoreFocus: !triggerGroup,
    onDismiss(reason) {
      onDismiss(reason);
      if (triggerGroup) anchor.current?.focus({ preventScroll: true });
    },
  });
  useLayoutEffect(() => {
    const el = panel.current;
    if (!host || !el) return;
    reposition();
    // Older WebViews keep the fixed positioning fallback.
    try {
      el.showPopover?.();
    } catch {
      /* Already promoted or unsupported. */
    }
    const update = (event: Event) => {
      if (event.target instanceof Node && el.contains(event.target)) return;
      reposition();
    };
    window.addEventListener("resize", update);
    window.addEventListener("scroll", update, true);
    return () => {
      window.removeEventListener("resize", update);
      window.removeEventListener("scroll", update, true);
      try {
        el.hidePopover?.();
      } catch {
        /* The native parent may have closed. */
      }
    };
  }, [host, panel, reposition]);
  return host;
}
