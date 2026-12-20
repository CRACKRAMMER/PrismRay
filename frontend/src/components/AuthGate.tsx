// SPDX-License-Identifier: MPL-2.0

import { InlineButton } from "@/components/ui/inline.tsx";
import React, { useCallback, useEffect, useRef, useState } from "react";
import { Fingerprint, KeyRound, Loader2, Lock, ShieldCheck } from "lucide-react";
import {
  API_URL,
  AUTH_REQUIRED_EVENT,
  type BiometricStatus,
  api,
  authenticateBiometric,
  formatApiError,
  getBiometricStatus,
  initializeBackend,
  isAndroidClient,
  isDesktop,
} from "../lib/api.ts";
import { useAppStore } from "../store/appStore.ts";
import { ConnectionError } from "./ConnectionError.tsx";
import { PrismRayLogo } from "./PrismRayLogo.tsx";
import { Button } from "./ui/button.tsx";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "./ui/card.tsx";
import { Input } from "./ui/input.tsx";

export function AuthGate({ children }: { children: React.ReactNode }) {
  const { authStatus, setAuthStatus, locale, setLocale, tr } = useAppStore();

  const [checking, setChecking] = useState(true);
  const [connectError, setConnectError] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [formError, setFormError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [biometricInfo, setBiometricInfo] = useState<BiometricStatus | null>(null);
  const [bioUnlocking, setBioUnlocking] = useState(false);
  const [idleLockedNotice, setIdleLockedNotice] = useState(false);
  const autoBioTriggeredRef = useRef(false);
  const lastActivityRef = useRef<number>(Date.now());
  const lastTouchSentRef = useRef<number>(0);
  const idleLockingRef = useRef(false);
  const currentCheck = useRef<AbortController | null>(null);

  const loadStatus = useCallback(async () => {
    currentCheck.current?.abort();
    const controller = new AbortController();
    const { signal } = controller;
    currentCheck.current = controller;
    setChecking(true);
    setConnectError("");
    try {
      await initializeBackend(signal);
      if (signal.aborted) return;
      const status = await api.getAuthStatus(signal);
      if (!signal.aborted) setAuthStatus(status);
    } catch (err) {
      if (!signal.aborted) setConnectError(formatApiError(err));
    } finally {
      if (!signal.aborted) {
        currentCheck.current = null;
        setChecking(false);
      }
    }
  }, [setAuthStatus]);

  useEffect(() => {
    void loadStatus();
    return () => currentCheck.current?.abort();
  }, [loadStatus]);

  useEffect(() => {
    if ((!isDesktop && !isAndroidClient()) || !authStatus?.biometric_enabled) {
      setBiometricInfo(null);
      return;
    }
    void getBiometricStatus().then(setBiometricInfo);
  }, [authStatus?.biometric_enabled]);

  const handleBiometricUnlock = useCallback(async () => {
    setFormError("");
    setBioUnlocking(true);
    try {
      const reason =
        locale === "zh-CN" ? "验证系统生物信息以解锁 PrismRay 配置库" : "Authenticate to unlock PrismRay";
      if (isAndroidClient()) {
        const res = await authenticateBiometric(reason);
        await api.biometricUnlock({ biometric_kek: res.biometric_kek });
      } else {
        const { challenge } = await api.requestBiometricChallenge();
        const res = await authenticateBiometric(reason, challenge);
        await api.biometricUnlock({ challenge, signature: res.signature });
      }
      const next = await api.getAuthStatus();
      setIdleLockedNotice(false);
      setAuthStatus(next);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : formatApiError(err));
    } finally {
      setBioUnlocking(false);
    }
  }, [locale, setAuthStatus]);

  const isUnlocked = Boolean(
    authStatus &&
      authStatus.initialized &&
      (!authStatus.authentication || (authStatus.authenticated && authStatus.unlocked && !authStatus.ui_locked)),
  );
  const initializing = Boolean(authStatus && !authStatus.initialized);

  // Refresh real lock-screen proxy/Tailscale status while locked (e.g. when toggled from Android Quick Settings tiles).
  const pollLocked = Boolean(authStatus && !checking && !isUnlocked && !initializing && !submitting && !bioUnlocking);
  useEffect(() => {
    if (!pollLocked) return;
    const controller = new AbortController();
    const { signal } = controller;
    let pending = false;
    const poll = () => {
      if (pending) return;
      pending = true;
      void api
        .getAuthStatus(signal)
        .then((next) => {
          if (!signal.aborted) setAuthStatus(next);
        })
        .catch(() => {})
        .finally(() => { pending = false; });
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") poll();
    };
    window.addEventListener("focus", poll);
    document.addEventListener("visibilitychange", onVisible);
    const timer = window.setInterval(poll, 5000);
    return () => {
      controller.abort();
      window.removeEventListener("focus", poll);
      document.removeEventListener("visibilitychange", onVisible);
      window.clearInterval(timer);
    };
  }, [pollLocked, setAuthStatus]);

  // Auto-prompt system biometric once per lock session when supported & enabled.
  useEffect(() => {
    if (isUnlocked) {
      autoBioTriggeredRef.current = false;
      return;
    }
    if (
      initializing ||
      !authStatus?.password_lock_enabled ||
      !authStatus?.biometric_enabled ||
      authStatus.biometric_auto_prompt === false ||
      !biometricInfo?.available ||
      bioUnlocking ||
      submitting ||
      autoBioTriggeredRef.current
    ) {
      return;
    }
    const triggerOnce = () => {
      if (autoBioTriggeredRef.current) return;
      if (typeof document !== "undefined" && document.visibilityState !== "visible") return;
      autoBioTriggeredRef.current = true;
      void handleBiometricUnlock();
    };
    if (typeof document !== "undefined" && document.visibilityState !== "visible") {
      document.addEventListener("visibilitychange", triggerOnce, { once: true });
      return () => document.removeEventListener("visibilitychange", triggerOnce);
    }
    const timer = window.setTimeout(triggerOnce, 120);
    return () => window.clearTimeout(timer);
  }, [
    isUnlocked,
    initializing,
    authStatus?.password_lock_enabled,
    authStatus?.biometric_enabled,
    authStatus?.biometric_auto_prompt,
    biometricInfo?.available,
    bioUnlocking,
    submitting,
    handleBiometricUnlock,
  ]);

  // Idle auto-lock monitor: locks UI/config access without interrupting running proxy.
  useEffect(() => {
    const idleMinutes = authStatus?.idle_lock_minutes ?? 0;
    const lockApplicable =
      isUnlocked &&
      Boolean(authStatus?.authentication) &&
      idleMinutes > 0 &&
      (authStatus?.mode === "web" || Boolean(authStatus?.password_lock_enabled));
    if (!lockApplicable || typeof window === "undefined") {
      return;
    }

    const idleMs = idleMinutes * 60_000;
    lastActivityRef.current = Date.now();
    lastTouchSentRef.current = Date.now();
    idleLockingRef.current = false;

    const recordActivity = () => {
      const now = Date.now();
      lastActivityRef.current = now;
      if (now - lastTouchSentRef.current >= 60_000) {
        lastTouchSentRef.current = now;
        void api.touchActivity().catch(() => {});
      }
    };

    const checkIdle = () => {
      if (idleLockingRef.current) return;
      if (Date.now() - lastActivityRef.current < idleMs) return;
      idleLockingRef.current = true;
      void api
        .lockSession()
        .catch(() => {})
        .then(() => api.getAuthStatus())
        .then((next) => {
          setIdleLockedNotice(true);
          setAuthStatus(next);
        })
        .catch(() => {
          setIdleLockedNotice(true);
          void loadStatus();
        })
        .finally(() => {
          idleLockingRef.current = false;
        });
    };

    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        checkIdle();
      }
    };

    const events: Array<keyof WindowEventMap> = ["pointerdown", "keydown", "wheel", "touchstart"];
    for (const ev of events) {
      window.addEventListener(ev, recordActivity, { passive: true });
    }
    document.addEventListener("visibilitychange", onVisibility);
    const timer = window.setInterval(checkIdle, 15_000);

    return () => {
      for (const ev of events) {
        window.removeEventListener(ev, recordActivity);
      }
      document.removeEventListener("visibilitychange", onVisibility);
      window.clearInterval(timer);
    };
  }, [
    isUnlocked,
    authStatus?.authentication,
    authStatus?.idle_lock_minutes,
    authStatus?.mode,
    authStatus?.password_lock_enabled,
    setAuthStatus,
    loadStatus,
  ]);

  useEffect(() => {
    const onAuthRequired = () => {
      setPassword("");
      setFormError("");
      void loadStatus();
    };
    window.addEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
    return () => window.removeEventListener(AUTH_REQUIRED_EVENT, onAuthRequired);
  }, [loadStatus]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authStatus) return;

    const initializing = !authStatus.initialized;
    setFormError("");

    if (initializing) {
      if (password.length < 8) {
        setFormError(
          locale === "zh-CN"
            ? "主密码长度至少需要 8 个字符"
            : "Master password must be at least 8 characters",
        );
        return;
      }
      if (password !== confirmPassword) {
        setFormError(tr("auth.passwordMismatch"));
        return;
      }
    }

    setSubmitting(true);
    try {
      if (initializing) {
        await api.initializeAuth(password, bootstrapToken.trim());
      } else {
        await api.loginAuth(password);
      }
      setPassword("");
      setConfirmPassword("");
      setBootstrapToken("");
      setIdleLockedNotice(false);
      const next = await api.getAuthStatus();
      setAuthStatus(next);
    } catch (err) {
      setFormError(formatApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  if (connectError && !authStatus) {
    return (
      <ConnectionError
        endpoint={API_URL}
        error={
          connectError === "backend_start_timeout" ? tr("auth.startTimeout")
          : connectError === "backend_stopping" ? tr("auth.stopping")
          : connectError
        }
        retrying={checking}
        onRetry={() => void loadStatus()}
      />
    );
  }

  if (checking && !authStatus) {
    return (
      <div className="flex min-h-dvh items-center justify-center bg-background p-4">
        <div role="status" className="flex items-center gap-3 rounded-xl border bg-card px-5 py-4 text-sm text-muted-foreground shadow-sm">
          <Loader2 className="h-4 w-4 animate-spin text-primary" aria-hidden="true" />
          <span>{tr("auth.checking")}</span>
        </div>
      </div>
    );
  }

  if (isUnlocked) {
    return <>{children}</>;
  }

  return (
    <div className="flex min-h-dvh flex-col items-center justify-center bg-background p-4">
      <div className="mb-4 flex w-full max-w-md items-center justify-between">
        <div className="flex items-center gap-2 font-semibold text-foreground">
          <PrismRayLogo className="h-7 w-7 shrink-0 rounded-[7px]" />
          <span>
            {tr("app.name")}{" "}
            <span className="text-xs font-normal text-muted-foreground">
              {authStatus?.app_version ? `v${authStatus.app_version.replace(/^v/i, "")}` : tr("app.version")}
            </span>
          </span>
        </div>
        <InlineButton
          type="button"
          onClick={() => setLocale(locale === "zh-CN" ? "en-US" : "zh-CN")}
          className="rounded-lg border bg-card px-2.5 py-1 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          {locale === "zh-CN" ? "English" : "中文"}
        </InlineButton>
      </div>

      <Card className="w-full max-w-md shadow-lg">
        <CardHeader className="space-y-2">
          <div className="flex items-center gap-2">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-primary/15 text-primary">
              {initializing ? (
                <KeyRound className="h-5 w-5" aria-hidden="true" />
              ) : (
                <Lock className="h-5 w-5" aria-hidden="true" />
              )}
            </span>
            <div>
              <CardTitle className="text-lg">
                {initializing ? tr("auth.initTitle") : tr("auth.unlockTitle")}
              </CardTitle>
              <CardDescription className="text-xs">
                {initializing ? tr("auth.initDesc") : tr("auth.unlockDesc")}
              </CardDescription>
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {!initializing && authStatus?.proxy_running ? (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
              <div className="flex min-w-0 items-center gap-2">
                <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{tr("auth.proxyRunningBadge")}</span>
              </div>
              {authStatus.tailscale_running ? (
                <span className="shrink-0 rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold">
                  Tailscale
                </span>
              ) : null}
            </div>
          ) : !initializing && authStatus?.ui_locked ? (
            <div className="flex items-center gap-2 rounded-lg border border-border bg-muted/50 px-3 py-2 text-xs text-muted-foreground">
              <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{tr("auth.proxyNotRunningLockedBadge")}</span>
            </div>
          ) : null}

          {!initializing && idleLockedNotice ? (
            <div className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
              {tr("auth.idleLockedNotice")}
            </div>
          ) : null}

          {!initializing && authStatus?.password_lock_enabled && authStatus?.biometric_enabled && biometricInfo?.available ? (
            <div className="space-y-2 border-b border-border pb-4">
              <Button
                type="button"
                className="w-full"
                disabled={bioUnlocking || submitting}
                onClick={() => void handleBiometricUnlock()}
              >
                {bioUnlocking ? (
                  <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" />
                ) : (
                  <Fingerprint className="mr-2 h-4 w-4" aria-hidden="true" />
                )}
                {bioUnlocking ? tr("auth.biometricAuthenticating") : tr("auth.biometricUnlock")}
              </Button>
              <p className="text-center text-[11px] text-muted-foreground">{biometricInfo.detail}</p>
            </div>
          ) : null}

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            {initializing && authStatus?.bootstrap_token_required ? (
              <div className="space-y-1.5">
                <label htmlFor="auth-bootstrap" className="text-xs font-medium text-foreground">
                  {tr("auth.bootstrapToken")}
                </label>
                <Input
                  id="auth-bootstrap"
                  type="text"
                  autoComplete="one-time-code"
                  value={bootstrapToken}
                  onChange={(e) => setBootstrapToken(e.target.value)}
                  required
                />
                <p className="text-xs text-muted-foreground">{tr("auth.bootstrapHint")}</p>
              </div>
            ) : null}

            <div className="space-y-1.5">
              <label htmlFor="auth-password" className="text-xs font-medium text-foreground">
                {tr("auth.password")}
              </label>
              <Input
                id="auth-password"
                type="password"
                autoComplete={initializing ? "new-password" : "current-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>

            {initializing ? (
              <div className="space-y-1.5">
                <label htmlFor="auth-confirm-password" className="text-xs font-medium text-foreground">
                  {tr("auth.confirmPassword")}
                </label>
                <Input
                  id="auth-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </div>
            ) : null}

            {/* Reserve fixed height so validation errors do not shift the submit button */}
            <div className="min-h-6 text-xs leading-5 text-destructive" role="alert" aria-live="polite">
              {formError || ""}
            </div>

            <Button type="submit" className="w-full" disabled={submitting}>
              {submitting ? <Loader2 className="mr-2 h-4 w-4 animate-spin" aria-hidden="true" /> : null}
              {initializing ? tr("auth.submitInit") : tr("auth.submitUnlock")}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
