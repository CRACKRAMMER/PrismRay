// SPDX-License-Identifier: MPL-2.0
package com.crackrammer.prismray

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.util.TimeZone

internal object AndroidBackendLauncher {
    private const val TAG = "PrismRayBackend"
    private const val PREFS_NAME = "prismray_prefs"
    private const val KEY_BOOT_AUTOSTART = "boot_autostart"
    private const val KEY_VPN_NOTIFICATION_ENABLED = "vpn_notification_enabled"

    private val lock = Any()

    fun isBootAutostartEnabled(context: Context): Boolean {
        return context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_BOOT_AUTOSTART, false)
    }

    fun setBootAutostartEnabled(context: Context, enabled: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_BOOT_AUTOSTART, enabled)
            .apply()
    }

    fun isVpnNotificationEnabled(context: Context): Boolean {
        return context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_VPN_NOTIFICATION_ENABLED, true)
    }

    fun setVpnNotificationEnabled(context: Context, enabled: Boolean) {
        context.applicationContext
            .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_VPN_NOTIFICATION_ENABLED, enabled)
            .apply()
    }

    private fun resolveDataDir(context: Context): File {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            val dataDir = context.dataDir
            if (File(dataDir, "prismray.db").exists() || File(dataDir, "runtime-ipc.json").exists()) {
                return dataDir
            }
        }
        return context.filesDir
    }

    fun isBackendAlive(context: Context): Boolean {
        val res = RuntimeIpc.request(context, "GET", "/api/auth/status")
        return res != null && res.statusCode in 200..299
    }

    /**
     * Ensures the in-process Rust `prismray-core` (inside `libfrontend_lib.so`) is listening for IPC requests.
     * Used during headless BOOT_COMPLETED, Android Always-on VPN, or cold-start Home Screen Widget toggles.
     */
    fun ensureBackendRunning(context: Context, timeoutMs: Long = 7000L): Boolean {
        val appCtx = context.applicationContext
        if (isBackendAlive(appCtx)) {
            return true
        }

        synchronized(lock) {
            if (isBackendAlive(appCtx)) {
                return true
            }

            val nativeDir = appCtx.applicationInfo.nativeLibraryDir.orEmpty()
            val dataDir = resolveDataDir(appCtx).apply { mkdirs() }
            val tmpDir = appCtx.cacheDir.apply { mkdirs() }
            val tz = TimeZone.getDefault()
            val tzId = tz.id.orEmpty()
            val tzOffsetSec = tz.getOffset(System.currentTimeMillis()) / 1000

            try {
                val ipcJson = PrismRayCoreNative.startCore(
                    dataDir.absolutePath,
                    tmpDir.absolutePath,
                    nativeDir,
                    tzId,
                    tzOffsetSec,
                )
                if (ipcJson.isBlank()) {
                    Log.e(TAG, "PrismRayCoreNative.startCore returned empty IPC response")
                    return false
                }
                try {
                    val parsed = org.json.JSONObject(ipcJson)
                    val errMsg = parsed.optString("error", "").trim()
                    if (errMsg.isNotEmpty() && parsed.optString("url", "").isBlank()) {
                        Log.e(TAG, "PrismRayCoreNative.startCore failed: $errMsg")
                        return false
                    }
                } catch (_: Throwable) {
                }
                RuntimeIpc.invalidateEndpointCache()
                Log.i(TAG, "Started in-process Rust PrismRay core in ${dataDir.absolutePath}")
            } catch (err: Throwable) {
                Log.e(TAG, "Failed to start in-process Rust PrismRay core: ${err.message}", err)
                return false
            }
        }

        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (isBackendAlive(appCtx)) {
                return true
            }
            try {
                Thread.sleep(150)
            } catch (_: InterruptedException) {
                break
            }
        }
        return isBackendAlive(appCtx)
    }
}
