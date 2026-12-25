package org.meshvpn.android.logic

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Pure Kotlin validation for imported invites, bundles, and legacy paths.json
 * files. Mirrors the rules in client/enroll/invite.go and
 * spec/proto/authority/README.md §5.6 without depending on Android's stubbed
 * org.json classes so unit tests run directly on the JVM.
 */
object ImportValidator {
    const val INVITE_URI_PREFIX = "meshvpn-invite:"
    const val INVITE_VERSION = 1
    const val MAX_INVITE_BYTES = 64 * 1024
    const val MAX_BUNDLE_BYTES = 8 * 1024 * 1024
    const val MAX_PATHS_JSON_BYTES = 4 * 1024 * 1024

    private const val HASH_HEX_LEN = 64
    private const val MAX_DEVICE_ID_HEX_LEN = 128
    private const val BUNDLE_TOKEN_BYTES = 24

    enum class ImportKind {
        PATHS_JSON,
        BUNDLE_CBOR,
        INVITE_JSON,
        UNKNOWN,
    }

    data class ValidatedInvite(
        val normalizedJson: String,
        val networkIdPrefix: String,
        val deviceIdPrefix: String,
        val authorityCount: Int,
    ) {
        override fun toString(): String =
            "ValidatedInvite(network=${networkIdPrefix}…, device=${deviceIdPrefix}…, authorities=$authorityCount)"
    }

    sealed class ValidationError(val code: String, message: String) : IllegalArgumentException(message) {
        class BadBase64(message: String) : ValidationError("bad_base64", message)
        class BadJson(message: String) : ValidationError("bad_json", message)
        class BadVersion(message: String) : ValidationError("bad_version", message)
        class BadLength(message: String) : ValidationError("bad_length", message)
        class BadValue(message: String) : ValidationError("bad_value", message)
        class BadFields(message: String) : ValidationError("bad_fields", message)
    }

    fun validateBundleBytes(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return "bundle file is empty"
        if (bytes.size > MAX_BUNDLE_BYTES) return "bundle exceeds ${MAX_BUNDLE_BYTES} bytes"
        return null
    }

    fun validatePathsJson(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return "paths.json is empty"
        if (bytes.size > MAX_PATHS_JSON_BYTES) return "paths.json exceeds ${MAX_PATHS_JSON_BYTES} bytes"
        val text = decodeUtf8Strict(bytes) ?: return "paths.json is not valid UTF-8"
        val root = try {
            StrictJson.parseObject(text)
        } catch (e: ValidationError) {
            return e.message ?: "invalid paths.json"
        }
        val paths = root["paths"]
        if (paths !is List<*> || paths.isEmpty()) {
            return "paths.json must contain a non-empty 'paths' array"
        }
        return null
    }

    fun classifyImport(fileName: String?, firstBytes: ByteArray): ImportKind {
        val lower = fileName?.lowercase().orEmpty()
        if (lower.endsWith(".cbor")) return ImportKind.BUNDLE_CBOR
        if (lower.endsWith("paths.json")) return ImportKind.PATHS_JSON

        val text = decodeUtf8Strict(firstBytes)?.trimStart()
        if (text != null) {
            if (text.startsWith(INVITE_URI_PREFIX)) return ImportKind.INVITE_JSON
            if (text.startsWith('{')) {
                if (text.contains("\"bundle_token\"") && text.contains("\"authorities\"")) {
                    return ImportKind.INVITE_JSON
                }
                if (text.contains("\"paths\"")) {
                    return ImportKind.PATHS_JSON
                }
            }
        }
        if (lower.endsWith(".json")) return ImportKind.UNKNOWN
        if (firstBytes.isNotEmpty() && (firstBytes[0].toInt() and 0xE0) in setOf(0xA0, 0x80, 0xD0)) {
            return ImportKind.BUNDLE_CBOR
        }
        return ImportKind.UNKNOWN
    }

    fun validateInvite(rawInput: String): Result<ValidatedInvite> {
        return try {
            val trimmed = rawInput.trim()
            if (trimmed.isEmpty()) {
                throw ValidationError.BadValue("empty invite")
            }
            if (trimmed.toByteArray(Charsets.UTF_8).size > MAX_INVITE_BYTES) {
                throw ValidationError.BadLength("invite exceeds $MAX_INVITE_BYTES bytes")
            }
            val jsonBytes = if (trimmed.startsWith(INVITE_URI_PREFIX)) {
                val payload = trimmed.removePrefix(INVITE_URI_PREFIX)
                decodeBase64UrlNoPadStrict(payload)
                    ?: throw ValidationError.BadBase64("invalid base64url in invite URI")
            } else {
                trimmed.toByteArray(Charsets.UTF_8)
            }
            val jsonText = decodeUtf8Strict(jsonBytes)
                ?: throw ValidationError.BadJson("invite JSON is not valid UTF-8")
            val top = StrictJson.parseObject(jsonText)

            val version = requireInt(top, "version")
            val networkId = requireString(top, "network_id")
            val deviceId = requireString(top, "device_id")
            val bundleToken = requireString(top, "bundle_token")
            val authRaw = top["authorities"]
                ?: throw ValidationError.BadJson("missing authorities")
            if (authRaw !is List<*>) {
                throw ValidationError.BadJson("authorities must be a JSON array")
            }

            // Validation order matches spec/proto/authority/README.md §5.6 steps 3–8.
            if (version != INVITE_VERSION) {
                throw ValidationError.BadVersion("unsupported invite version $version")
            }
            if (!isHexOfLength(networkId, HASH_HEX_LEN)) {
                throw ValidationError.BadLength("network_id must be 64 hex characters")
            }
            if (!isValidDeviceIdHex(deviceId)) {
                throw ValidationError.BadLength("device_id must be hex encoding 1..64 bytes")
            }
            val tokenBytes = decodeBase64UrlNoPadStrict(bundleToken)
            if (tokenBytes == null || tokenBytes.size != BUNDLE_TOKEN_BYTES) {
                throw ValidationError.BadLength("bundle_token must be unpadded base64url of 24 bytes")
            }
            if (authRaw.isEmpty()) {
                throw ValidationError.BadValue("invite must list at least one authority")
            }

            val normalizedAuthorities = ArrayList<Map<String, Any>>(authRaw.size)
            for ((idx, item) in authRaw.withIndex()) {
                if (item !is Map<*, *>) {
                    throw ValidationError.BadJson("authorities[$idx] must be a JSON object")
                }
                @Suppress("UNCHECKED_CAST")
                val authMap = item as Map<String, Any?>
                val url = requireString(authMap, "url")
                val pinKey = optionalString(authMap, "pin_key")
                val pinId = optionalString(authMap, "pin_id")
                val webpki = optionalBool(authMap, "webpki")

                validateAuthority(idx, url, pinKey, pinId, webpki)

                val normAuth = LinkedHashMap<String, Any>()
                normAuth["url"] = url
                if (pinKey.isNotEmpty()) normAuth["pin_key"] = pinKey.lowercase()
                if (pinId.isNotEmpty()) normAuth["pin_id"] = pinId.lowercase()
                if (webpki) normAuth["webpki"] = true
                normalizedAuthorities.add(normAuth)
            }

            val normNet = networkId.lowercase()
            val normDev = deviceId.lowercase()
            val normalizedJson = buildString {
                append("{\"version\":1,")
                append("\"network_id\":\"").append(normNet).append("\",")
                append("\"device_id\":\"").append(normDev).append("\",")
                append("\"bundle_token\":\"").append(bundleToken).append("\",")
                append("\"authorities\":[")
                normalizedAuthorities.forEachIndexed { i, auth ->
                    if (i > 0) append(',')
                    append("{\"url\":\"").append(escapeJson(auth["url"] as String)).append('"')
                    (auth["pin_key"] as? String)?.let {
                        append(",\"pin_key\":\"").append(it).append('"')
                    }
                    (auth["pin_id"] as? String)?.let {
                        append(",\"pin_id\":\"").append(it).append('"')
                    }
                    if (auth["webpki"] == true) {
                        append(",\"webpki\":true")
                    }
                    append('}')
                }
                append("]}")
            }

            Result.success(
                ValidatedInvite(
                    normalizedJson = normalizedJson,
                    networkIdPrefix = normNet.take(12),
                    deviceIdPrefix = normDev.take(minOf(12, normDev.length)),
                    authorityCount = normalizedAuthorities.size,
                )
            )
        } catch (e: ValidationError) {
            Result.failure(e)
        }
    }

    fun redactSecret(message: String, secrets: List<String>): String {
        var out = message
        for (secret in secrets) {
            val trimmed = secret.trim()
            if (trimmed.isNotEmpty()) {
                out = out.replace(trimmed, "[REDACTED]")
            }
        }
        return out
    }

    private fun validateAuthority(
        idx: Int,
        url: String,
        pinKey: String,
        pinId: String,
        webpki: Boolean,
    ) {
        if (url.isEmpty()) {
            throw ValidationError.BadValue("authorities[$idx]: authority url is empty")
        }
        if (url.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) {
            throw ValidationError.BadValue("authorities[$idx]: invalid authority url")
        }
        val schemeEnd = url.indexOf("://")
        if (schemeEnd <= 0 || url.substring(0, schemeEnd) != "https") {
            throw ValidationError.BadValue("authorities[$idx]: authority url must use https scheme")
        }
        val rest = url.substring(schemeEnd + 3)
        val authorityEnd = rest.indexOfFirst { it == '/' || it == '?' || it == '#' }
        val hostPart = if (authorityEnd >= 0) rest.substring(0, authorityEnd) else rest
        val cleanHost = hostPart.substringAfter('@')
        if (cleanHost.isEmpty() || cleanHost.startsWith(':')) {
            throw ValidationError.BadValue("authorities[$idx]: authority url missing host")
        }
        if (pinKey.isNotEmpty() && !isHexOfLength(pinKey, HASH_HEX_LEN)) {
            throw ValidationError.BadLength("authorities[$idx]: pin_key must be 64 hex characters")
        }
        if (pinId.isNotEmpty() && !isHexOfLength(pinId, HASH_HEX_LEN)) {
            throw ValidationError.BadLength("authorities[$idx]: pin_id must be 64 hex characters")
        }
        if (pinKey.isEmpty() && pinId.isEmpty() && !webpki) {
            throw ValidationError.BadFields(
                "authorities[$idx]: must set pin_key, pin_id, or webpki=true"
            )
        }
    }

    private fun requireInt(map: Map<String, Any?>, key: String): Int {
        if (!map.containsKey(key)) throw ValidationError.BadJson("missing $key")
        val value = map[key]
        if (value !is Long || value < Int.MIN_VALUE || value > Int.MAX_VALUE) {
            throw ValidationError.BadJson("$key must be an integer")
        }
        return value.toInt()
    }

    private fun requireString(map: Map<String, Any?>, key: String): String {
        if (!map.containsKey(key)) throw ValidationError.BadJson("missing $key")
        val value = map[key]
        if (value !is String) throw ValidationError.BadJson("$key must be a string")
        return value
    }

    private fun optionalString(map: Map<String, Any?>, key: String): String {
        if (!map.containsKey(key)) return ""
        val value = map[key]
        if (value !is String) throw ValidationError.BadJson("$key must be a string")
        return value
    }

    private fun optionalBool(map: Map<String, Any?>, key: String): Boolean {
        if (!map.containsKey(key)) return false
        val value = map[key]
        if (value !is Boolean) throw ValidationError.BadJson("$key must be a boolean")
        return value
    }

    private fun isHexOfLength(s: String, expectedLen: Int): Boolean {
        if (s.length != expectedLen) return false
        return s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    private fun isValidDeviceIdHex(s: String): Boolean {
        if (s.length < 2 || s.length > MAX_DEVICE_ID_HEX_LEN || s.length % 2 != 0) return false
        return s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }
    }

    internal fun decodeBase64UrlNoPadStrict(input: String): ByteArray? {
        if (input.isEmpty()) return null
        val rem = input.length % 4
        if (rem == 1) return null
        val fullGroups = input.length / 4
        val outLen = fullGroups * 3 + when (rem) {
            2 -> 1
            3 -> 2
            else -> 0
        }
        val out = ByteArray(outLen)
        var inIdx = 0
        var outIdx = 0
        repeat(fullGroups) {
            val v0 = base64UrlValue(input[inIdx++])
            val v1 = base64UrlValue(input[inIdx++])
            val v2 = base64UrlValue(input[inIdx++])
            val v3 = base64UrlValue(input[inIdx++])
            if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return null
            val triple = (v0 shl 18) or (v1 shl 12) or (v2 shl 6) or v3
            out[outIdx++] = (triple ushr 16).toByte()
            out[outIdx++] = (triple ushr 8).toByte()
            out[outIdx++] = triple.toByte()
        }
        // Reject non-canonical trailing pad bits (mirrors Go base64.RawURLEncoding.Strict).
        if (rem == 2) {
            val v0 = base64UrlValue(input[inIdx++])
            val v1 = base64UrlValue(input[inIdx])
            if (v0 < 0 || v1 < 0 || (v1 and 0x0F) != 0) return null
            out[outIdx] = ((v0 shl 2) or (v1 ushr 4)).toByte()
        } else if (rem == 3) {
            val v0 = base64UrlValue(input[inIdx++])
            val v1 = base64UrlValue(input[inIdx++])
            val v2 = base64UrlValue(input[inIdx])
            if (v0 < 0 || v1 < 0 || v2 < 0 || (v2 and 0x03) != 0) return null
            out[outIdx++] = ((v0 shl 2) or (v1 ushr 4)).toByte()
            out[outIdx] = (((v1 and 0x0F) shl 4) or (v2 ushr 2)).toByte()
        }
        return out
    }

    private fun base64UrlValue(ch: Char): Int = when (ch) {
        in 'A'..'Z' -> ch - 'A'
        in 'a'..'z' -> ch - 'a' + 26
        in '0'..'9' -> ch - '0' + 52
        '-' -> 62
        '_' -> 63
        else -> -1
    }

    private fun decodeUtf8Strict(bytes: ByteArray): String? {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    private fun escapeJson(s: String): String = buildString(s.length) {
        for (ch in s) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> append(ch)
            }
        }
    }

    /**
     * Minimal strict JSON parser for invite and paths.json validation on both
     * Android and plain JVM unit tests.
     */
    private class StrictJson(private val src: String) {
        private var pos = 0

        companion object {
            fun parseObject(src: String): Map<String, Any?> {
                val p = StrictJson(src)
                p.skipWs()
                val obj = p.readObject()
                p.skipWs()
                if (p.pos != src.length) {
                    throw ValidationError.BadJson("trailing data after JSON")
                }
                return obj
            }
        }

        private fun readValue(): Any? {
            skipWs()
            if (pos >= src.length) throw ValidationError.BadJson("unexpected end of JSON")
            return when (src[pos]) {
                '{' -> readObject()
                '[' -> readArray()
                '"' -> readString()
                't' -> readLiteral("true", true)
                'f' -> readLiteral("false", false)
                'n' -> readLiteral("null", null)
                '-', in '0'..'9' -> readNumber()
                else -> throw ValidationError.BadJson("invalid JSON token")
            }
        }

        private fun readObject(): Map<String, Any?> {
            expect('{')
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (peek() == '}') {
                pos++
                return map
            }
            while (true) {
                skipWs()
                val key = readString()
                skipWs()
                expect(':')
                val value = readValue()
                map[key] = value
                skipWs()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw ValidationError.BadJson("expected ',' or '}' in object")
                }
            }
        }

        private fun readArray(): List<Any?> {
            expect('[')
            val list = ArrayList<Any?>()
            skipWs()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(readValue())
                skipWs()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw ValidationError.BadJson("expected ',' or ']' in array")
                }
            }
        }

        private fun readString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (pos >= src.length) throw ValidationError.BadJson("unterminated escape")
                        val esc = src[pos++]
                        when (esc) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) {
                                    throw ValidationError.BadJson("invalid unicode escape")
                                }
                                val hex = src.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw ValidationError.BadJson("invalid unicode escape")
                                pos += 4
                                sb.append(code.toChar())
                            }
                            else -> throw ValidationError.BadJson("invalid escape character")
                        }
                    }
                    ch.code < 0x20 -> throw ValidationError.BadJson("unescaped control character")
                    else -> sb.append(ch)
                }
            }
            throw ValidationError.BadJson("unterminated string")
        }

        private fun readLiteral(expected: String, value: Any?): Any? {
            if (!src.startsWith(expected, pos)) {
                throw ValidationError.BadJson("invalid JSON literal")
            }
            pos += expected.length
            return value
        }

        private fun readNumber(): Any {
            val start = pos
            if (peek() == '-') pos++
            if (pos >= src.length || !src[pos].isDigit()) {
                throw ValidationError.BadJson("invalid number")
            }
            if (src[pos] == '0') {
                pos++
            } else {
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                if (pos >= src.length || !src[pos].isDigit()) {
                    throw ValidationError.BadJson("invalid fraction")
                }
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                if (pos >= src.length || !src[pos].isDigit()) {
                    throw ValidationError.BadJson("invalid exponent")
                }
                while (pos < src.length && src[pos].isDigit()) pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: throw ValidationError.BadJson("invalid float")
            } else {
                token.toLongOrNull() ?: throw ValidationError.BadJson("integer overflow")
            }
        }

        private fun skipWs() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        private fun peek(): Char = if (pos < src.length) src[pos] else '\u0000'

        private fun expect(ch: Char) {
            if (pos >= src.length || src[pos] != ch) {
                throw ValidationError.BadJson("expected '$ch'")
            }
            pos++
        }
    }
}
