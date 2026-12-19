// SPDX-License-Identifier: MPL-2.0

import { dialogClosedBy, useDialogLayer } from "./layers.ts";
import React, { useEffect, useRef } from "react";
import { cn } from "../../lib/utils.ts";
import {
  type ClientPoint,
  isPointOutsideRect,
  swallowNextClickAfterDismiss,
} from "../../lib/overlayDismiss.ts";

export interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  className?: string;
  children: React.ReactNode;
}

/**
 * Accessible native modal <dialog> wrapper promoted to browser top layer via showModal().
 * Uses native closedby="any" light dismiss with click-through suppression and a bounding-box
 * click fallback for browsers without closedby support.
 */
export function ModalDialog({
  open,
  onClose,
  ariaLabel,
  ariaLabelledBy,
  className,
  children,
}: ModalDialogProps) {
  const dlgRef = useRef<HTMLDialogElement | null>(null);
  const pointerDownOutsideRef = useRef<ClientPoint | null>(null);
  useDialogLayer(open, dlgRef, pointerDownOutsideRef, onClose);

  useEffect(() => {
    const dlg = dlgRef.current;
    if (!dlg) return;
    if (open) {
      pointerDownOutsideRef.current = null;
      if (!dlg.open) {
        dlg.showModal();
        dlg.focus({ preventScroll: true });
      }
    } else if (dlg.open) {
      pointerDownOutsideRef.current = null;
      dlg.close();
    }
  }, [open]);

  return (
    <dialog
      ref={dlgRef}
      tabIndex={-1}
      aria-label={ariaLabel}
      aria-labelledby={ariaLabelledBy}
      closedby={dialogClosedBy()}
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        const outsidePt = pointerDownOutsideRef.current;
        pointerDownOutsideRef.current = null;
        if (outsidePt) {
          swallowNextClickAfterDismiss(outsidePt.x, outsidePt.y);
        }
        onClose();
      }}
      onClose={(e) => {
        if (e.target !== dlgRef.current) return;
        const outsidePt = pointerDownOutsideRef.current;
        pointerDownOutsideRef.current = null;
        if (outsidePt) {
          swallowNextClickAfterDismiss(outsidePt.x, outsidePt.y);
        }
        if (open) onClose();
      }}
      onPointerDown={(e) => {
        e.stopPropagation();
        const dlg = dlgRef.current;
        if (!dlg || e.target !== dlg) {
          pointerDownOutsideRef.current = null;
          return;
        }
        pointerDownOutsideRef.current = isPointOutsideRect(
          e.clientX,
          e.clientY,
          dlg.getBoundingClientRect(),
        )
          ? { x: e.clientX, y: e.clientY }
          : null;
      }}
      onPointerCancel={() => {
        pointerDownOutsideRef.current = null;
      }}
      onClick={(e) => {
        const dlg = dlgRef.current;
        const startedOutside = pointerDownOutsideRef.current;
        if (e.target !== dlg) {
          pointerDownOutsideRef.current = null;
          return;
        }
        if (startedOutside && dlg && isPointOutsideRect(e.clientX, e.clientY, dlg.getBoundingClientRect())) {
          pointerDownOutsideRef.current = null;
          e.preventDefault();
          e.stopPropagation();
          onClose();
          return;
        }
        pointerDownOutsideRef.current = null;
      }}
      className={cn("prism-modal-dialog outline-none", className)}
    >
      {children}
    </dialog>
  );
}
