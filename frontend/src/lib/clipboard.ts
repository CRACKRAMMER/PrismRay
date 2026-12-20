// SPDX-License-Identifier: MPL-2.0

export async function copyTextSafe(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (window.PrismRayAndroid?.copyToClipboard?.(text)) return true;
  } catch {
    // The native clipboard may be unavailable in the current Activity.
  }
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Older WebViews and HTTP headless installations can require the DOM fallback.
  }

  const previous = document.activeElement;
  const field = document.createElement("textarea");
  try {
    field.value = text;
    field.readOnly = true;
    field.style.cssText = "position:fixed;inset:0 auto auto 0;opacity:0;pointer-events:none";
    // Elements outside a native modal are inert.
    (previous?.closest("dialog[open]") ?? document.body).appendChild(field);
    field.select();
    field.setSelectionRange(0, text.length);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    field.remove();
    if (previous instanceof HTMLElement && previous.isConnected) previous.focus({ preventScroll: true });
  }
}
