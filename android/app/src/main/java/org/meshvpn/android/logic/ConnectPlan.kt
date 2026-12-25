package org.meshvpn.android.logic

/**
 * Pure Kotlin decision logic for "paste invite -> connect" and offline bundle
 * verification results so every branch is unit-tested on the JVM.
 */
sealed class ConnectPlan {
    data class UsePathsFile(val path: String) : ConnectPlan()
    data class EnrollAndConnect(val invite: ImportValidator.ValidatedInvite) : ConnectPlan()
    data object UseActiveBundle : ConnectPlan()
    data class Fail(val reason: String, val holdTunLocked: Boolean) : ConnectPlan()
}

fun planConnect(
    hasPathsFile: Boolean,
    pathsFilePath: String,
    hasActiveBundle: Boolean,
    pendingInvite: ImportValidator.ValidatedInvite?,
    tunAlreadyOpen: Boolean,
    noConfigMessage: String,
    tunLockedInviteMessage: String,
): ConnectPlan {
    if (hasPathsFile) {
        return ConnectPlan.UsePathsFile(pathsFilePath)
    }
    if (hasActiveBundle) {
        return ConnectPlan.UseActiveBundle
    }
    if (pendingInvite != null) {
        if (tunAlreadyOpen) {
            // Never close an established fail-closed TUN blackhole or send
            // enrollment traffic into it unprotected.
            return ConnectPlan.Fail(tunLockedInviteMessage, holdTunLocked = true)
        }
        return ConnectPlan.EnrollAndConnect(pendingInvite)
    }
    return ConnectPlan.Fail(noConfigMessage, holdTunLocked = tunAlreadyOpen)
}

fun sanitizeEnrollError(
    rawMessage: String?,
    secrets: List<String>,
    fallback: String = "enrollment failed",
): String {
    val base = if (rawMessage.isNullOrBlank()) fallback else rawMessage
    return StatusMapper.sanitizeError(ImportValidator.redactSecret(base, secrets))
}

fun sanitizeBundleError(
    rawMessage: String?,
    fallback: String = "bundle verification failed",
): String {
    val base = if (rawMessage.isNullOrBlank()) fallback else rawMessage
    return StatusMapper.sanitizeError(base)
}

fun canConnectWithConfig(
    hasActiveBundle: Boolean,
    hasPathsFile: Boolean,
    hasPendingInvite: Boolean,
): Boolean = hasActiveBundle || hasPathsFile || hasPendingInvite

fun installVerifiedBundle(
    bytes: ByteArray,
    ensureDirs: () -> Unit,
    installer: (ByteArray) -> Long,
    onInstalled: () -> Unit = {},
): Result<Long> {
    val sizeErr = ImportValidator.validateBundleBytes(bytes)
    if (sizeErr != null) {
        return Result.failure(IllegalArgumentException(sizeErr))
    }
    return try {
        ensureDirs()
        val seq = installer(bytes)
        onInstalled()
        Result.success(seq)
    } catch (e: Exception) {
        Result.failure(IllegalStateException(sanitizeBundleError(e.message)))
    }
}
