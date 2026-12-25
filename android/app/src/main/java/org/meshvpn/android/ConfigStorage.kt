package org.meshvpn.android

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import org.meshvpn.android.logic.ImportValidator
import org.meshvpn.android.logic.canConnectWithConfig
import org.meshvpn.android.logic.installVerifiedBundle
import org.meshvpn.core.androidvpn.Androidvpn

/**
 * Manages app-private storage under noBackupFilesDir/meshvpn so device keys,
 * bundles, and pending invites are never included in cloud backups or device
 * transfers.
 */
class ConfigStorage(
    private val context: Context,
    private val bundleInstaller: (stateDir: String, raw: ByteArray) -> Long = { dir, raw ->
        Androidvpn.installBundle(dir, raw)
    },
) {
    data class Summary(
        val hasActiveBundle: Boolean,
        val hasPathsFile: Boolean,
        val hasStagedBundle: Boolean,
        val pendingInvite: ImportValidator.ValidatedInvite?,
    ) {
        fun canConnect(): Boolean =
            canConnectWithConfig(
                hasActiveBundle = hasActiveBundle,
                hasPathsFile = hasPathsFile,
                hasPendingInvite = pendingInvite != null,
            )
    }

    sealed class FileImportResult {
        data object PathsSaved : FileImportResult()
        data class BundleInstalled(val seq: Long) : FileImportResult()
        data class InviteSaved(val invite: ImportValidator.ValidatedInvite) : FileImportResult()
        data class Failed(val reason: String) : FileImportResult()
    }

    val stateDir: File
        get() = File(context.noBackupFilesDir, STATE_DIR_NAME)

    val cacheDir: File
        get() = File(stateDir, CACHE_DIR_NAME)

    val bundleFile: File
        get() = File(stateDir, ACTIVE_BUNDLE_FILE)

    val stateJsonFile: File
        get() = File(stateDir, STATE_JSON_FILE)

    val deviceKeyFile: File
        get() = File(stateDir, DEVICE_KEY_FILE)

    val pathsFile: File
        get() = File(stateDir, PATHS_FILE)

    val stagedBundleFile: File
        get() = File(stateDir, STAGED_BUNDLE_FILE)

    val pendingInviteFile: File
        get() = File(stateDir, PENDING_INVITE_FILE)

    fun ensureDirs() {
        if (!stateDir.exists() && !stateDir.mkdirs()) {
            throw IOException("failed to create state directory")
        }
        if (!cacheDir.exists() && !cacheDir.mkdirs()) {
            throw IOException("failed to create cache directory")
        }
    }

    fun hasCompleteActiveBundle(): Boolean =
        bundleFile.isFile && stateJsonFile.isFile && deviceKeyFile.isFile

    fun summary(): Summary {
        val pending = readPendingInvite()
        return Summary(
            hasActiveBundle = hasCompleteActiveBundle(),
            hasPathsFile = pathsFile.isFile,
            hasStagedBundle = stagedBundleFile.isFile,
            pendingInvite = pending,
        )
    }

    fun savePendingInvite(rawInput: String): Result<ImportValidator.ValidatedInvite> {
        val validated = ImportValidator.validateInvite(rawInput)
        if (validated.isFailure) return validated
        val invite = validated.getOrThrow()
        return try {
            ensureDirs()
            writeAtomic(pendingInviteFile, invite.normalizedJson.toByteArray(Charsets.UTF_8))
            Result.success(invite)
        } catch (e: IOException) {
            Result.failure(IOException("failed to persist invite"))
        }
    }

    fun clearPathsFile(): Boolean = !pathsFile.exists() || pathsFile.delete()

    fun clearPendingInvite(): Boolean = !pendingInviteFile.exists() || pendingInviteFile.delete()

    fun clearStagedBundle(): Boolean = !stagedBundleFile.exists() || stagedBundleFile.delete()

    fun importDocument(uri: Uri): FileImportResult {
        return try {
            val fileName = queryDisplayName(uri)
            val bytes = readBounded(uri, ImportValidator.MAX_BUNDLE_BYTES)
                ?: return FileImportResult.Failed(
                    "file exceeds ${ImportValidator.MAX_BUNDLE_BYTES} bytes"
                )
            if (bytes.isEmpty()) {
                return FileImportResult.Failed("file is empty")
            }

            val previewLen = minOf(bytes.size, 4096)
            when (ImportValidator.classifyImport(fileName, bytes.copyOfRange(0, previewLen))) {
                ImportValidator.ImportKind.PATHS_JSON -> {
                    val err = ImportValidator.validatePathsJson(bytes)
                    if (err != null) return FileImportResult.Failed(err)
                    ensureDirs()
                    writeAtomic(pathsFile, bytes)
                    FileImportResult.PathsSaved
                }
                ImportValidator.ImportKind.BUNDLE_CBOR -> {
                    val installRes = installVerifiedBundle(
                        bytes = bytes,
                        ensureDirs = { ensureDirs() },
                        installer = { raw -> bundleInstaller(stateDir.absolutePath, raw) },
                        onInstalled = { clearStagedBundle() },
                    )
                    installRes.fold(
                        onSuccess = { seq -> FileImportResult.BundleInstalled(seq) },
                        onFailure = { err -> FileImportResult.Failed(err.message ?: "bundle verification failed") },
                    )
                }
                ImportValidator.ImportKind.INVITE_JSON -> {
                    if (bytes.size > ImportValidator.MAX_INVITE_BYTES) {
                        return FileImportResult.Failed(
                            "invite exceeds ${ImportValidator.MAX_INVITE_BYTES} bytes"
                        )
                    }
                    val text = bytes.toString(Charsets.UTF_8)
                    val res = savePendingInvite(text)
                    res.fold(
                        onSuccess = { FileImportResult.InviteSaved(it) },
                        onFailure = {
                            val msg = ImportValidator.redactSecret(
                                it.message ?: "invalid invite",
                                listOf(text),
                            )
                            FileImportResult.Failed(msg)
                        },
                    )
                }
                ImportValidator.ImportKind.UNKNOWN -> {
                    FileImportResult.Failed("unsupported file type (expected bundle.cbor, paths.json, or invite)")
                }
            }
        } catch (e: IOException) {
            FileImportResult.Failed("failed to read file")
        } catch (e: SecurityException) {
            FileImportResult.Failed("permission denied while reading file")
        }
    }

    fun readPendingInvite(): ImportValidator.ValidatedInvite? {
        if (!pendingInviteFile.isFile) return null
        return try {
            if (pendingInviteFile.length() > ImportValidator.MAX_INVITE_BYTES) return null
            val text = pendingInviteFile.readText(Charsets.UTF_8)
            ImportValidator.validateInvite(text).getOrNull()
        } catch (_: IOException) {
            null
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return try {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                }
        } catch (_: Exception) {
            null
        }
    }

    private fun readBounded(uri: Uri, maxBytes: Int): ByteArray? {
        val stream = context.contentResolver.openInputStream(uri)
            ?: throw IOException("unable to open selected document")
        stream.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val read = input.read(buf)
                if (read < 0) break
                total += read
                if (total > maxBytes) return null
                out.write(buf, 0, read)
            }
            return out.toByteArray()
        }
    }

    private fun writeAtomic(target: File, data: ByteArray) {
        val parent = target.parentFile ?: throw IOException("missing parent directory")
        val tmp = File(parent, ".${target.name}.tmp")
        FileOutputStream(tmp).use { fos ->
            fos.write(data)
            fos.flush()
            fos.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IOException("atomic rename failed for ${target.name}")
        }
    }

    companion object {
        private const val STATE_DIR_NAME = "meshvpn"
        private const val CACHE_DIR_NAME = "cache"
        private const val ACTIVE_BUNDLE_FILE = "bundle.cbor"
        private const val STATE_JSON_FILE = "state.json"
        private const val DEVICE_KEY_FILE = "device.key"
        private const val PATHS_FILE = "paths.json"
        private const val STAGED_BUNDLE_FILE = "imported_bundle.cbor"
        private const val PENDING_INVITE_FILE = "pending_invite.json"
    }
}
