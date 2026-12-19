// SPDX-License-Identifier: MPL-2.0

import React, { useEffect, useRef, useState } from "react";
import { KeyRound, ShieldCheck, X } from "lucide-react";
import { api, formatApiError } from "../lib/api.ts";
import { useAppStore } from "../store/appStore.ts";
import { Button } from "./ui/button.tsx";
import { Input } from "./ui/input.tsx";
import { ModalDialog } from "./ui/modal-dialog.tsx";

export interface SudoPasswordModalProps {
  open: boolean;
  onClose: () => void;
  os?: string;
  sudoCached?: boolean;
  autoEnableTun?: boolean;
  onSuccess?: () => Promise<void> | void;
}

export function SudoPasswordModal({
  open,
  onClose,
  os,
  sudoCached = false,
  autoEnableTun = false,
  onSuccess,
}: SudoPasswordModalProps) {
  const { tr, notify } = useAppStore();
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);
  const passwordId = React.useId();

  useEffect(() => {
    setPassword("");
    setError("");
    if (open) inputRef.current?.focus({ preventScroll: true });
  }, [open]);

  // The disabled field loses focus during submission. Restore it only after a rejection.
  React.useLayoutEffect(() => {
    if (open && error && !submitting) inputRef.current?.focus({ preventScroll: true });
  }, [open, error, submitting]);

  const handleClose = () => {
    if (submitting) return;
    setPassword("");
    setError("");
    onClose();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) {
      setError(tr("sudoModal.passwordRequired"));
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await api.cacheSudo(password);
      setPassword("");
      notify(tr("sudoModal.saved"));
      onClose();
      if (onSuccess) {
        await onSuccess();
      }
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const isDarwin = os === "darwin";

  return (
    <ModalDialog
      open={open}
      onClose={handleClose}
      ariaLabel={tr("sudoModal.title")}
      className="w-full max-w-md rounded-2xl border border-border bg-card p-5 text-card-foreground shadow-2xl"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary">
            <KeyRound className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <h2 className="text-base font-semibold leading-tight text-foreground">
              {sudoCached ? tr("sudoModal.updateTitle") : tr("sudoModal.title")}
            </h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {isDarwin ? tr("sudoModal.subtitleDarwin") : tr("sudoModal.subtitleLinux")}
            </p>
          </div>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          className="h-8 w-8 shrink-0"
          aria-label={tr("action.cancel")}
          disabled={submitting}
          onClick={handleClose}
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>

      <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3.5">
        <div className="rounded-[10px] border border-border bg-muted/30 p-3 text-xs leading-relaxed text-muted-foreground">
          {isDarwin ? tr("sudoModal.securityNoteDarwin") : tr("sudoModal.securityNoteLinux")}
        </div>

        <div className="space-y-1.5">
          <label htmlFor={passwordId} className="text-xs font-medium text-foreground">
            {tr("sudoModal.passwordLabel")}
          </label>
          <Input
            id={passwordId}
            ref={inputRef}
            type="password"
            autoComplete="current-password"
            placeholder={tr("sudoModal.passwordPlaceholder")}
            value={password}
            disabled={submitting}
            onChange={(e) => {
              setPassword(e.target.value);
              if (error) setError("");
            }}
          />
        </div>

        {error ? (
          <div
            role="alert"
            className="rounded-lg border border-destructive/35 bg-destructive/10 px-3 py-2 text-xs text-destructive"
          >
            {error}
          </div>
        ) : null}

        <div className="flex items-center justify-end gap-2 pt-1">
          <Button type="button" variant="outline" size="sm" disabled={submitting} onClick={handleClose}>
            {tr("action.cancel")}
          </Button>
          <Button type="submit" size="sm" disabled={submitting || !password}>
            <ShieldCheck className="mr-1.5 h-4 w-4" aria-hidden="true" />
            {submitting
              ? tr("sudoModal.verifying")
              : autoEnableTun
                ? tr("sudoModal.verifyAndEnableTun")
                : tr("sudoModal.verifyAndSave")}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}
