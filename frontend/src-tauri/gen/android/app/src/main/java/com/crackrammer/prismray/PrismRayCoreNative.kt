// SPDX-License-Identifier: MPL-2.0
package com.crackrammer.prismray

/**
 * JNI bridge to the in-process Rust `prismray-core` engine compiled inside `libfrontend_lib.so`.
 */
internal object PrismRayCoreNative {
    init {
        System.loadLibrary("frontend_lib")
    }

    external fun startCore(
        dataDir: String,
        cacheDir: String,
        nativeLibDir: String,
        tzName: String,
        tzOffsetSec: Int,
    ): String

    external fun stopCore()

    external fun isRunning(): Boolean

    external fun getIpcJson(): String
}
