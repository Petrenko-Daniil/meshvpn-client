package org.meshvpn.android.logic

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ImportValidatorTest {
    private val validNetId = "01".repeat(32)
    private val validDevId = "ab".repeat(16)
    private val validPinKey = "cd".repeat(32)
    private val validToken = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(24) { it.toByte() })

    private fun validInviteJson(
        version: Int = 1,
        netId: String = validNetId,
        devId: String = validDevId,
        token: String = validToken,
        authoritiesJson: String = """[{"url":"https://192.0.2.10:8443/secret","pin_key":"$validPinKey"}]""",
    ): String = """{"version":$version,"network_id":"$netId","device_id":"$devId","bundle_token":"$token","authorities":$authoritiesJson}"""

    @Test
    fun acceptsValidInviteJsonAndUriAndRedactsToString() {
        val json = validInviteJson()
        val r1 = ImportValidator.validateInvite(json)
        assertTrue(r1.isSuccess)
        val inv = r1.getOrThrow()
        assertEquals(validNetId.take(12), inv.networkIdPrefix)
        assertEquals(validDevId.take(12), inv.deviceIdPrefix)
        assertEquals(1, inv.authorityCount)
        assertFalse(inv.toString().contains(validToken))
        assertFalse(inv.toString().contains("/secret"))

        val uri = ImportValidator.INVITE_URI_PREFIX +
            Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray(Charsets.UTF_8))
        val r2 = ImportValidator.validateInvite(uri)
        assertTrue(r2.isSuccess)
        assertEquals(inv.normalizedJson, r2.getOrThrow().normalizedJson)
    }

    @Test
    fun rejectsBadInvitesWithStableCodes() {
        fun codeOf(input: String): String? {
            val err = ImportValidator.validateInvite(input).exceptionOrNull()
            return (err as? ImportValidator.ValidationError)?.code
        }

        assertEquals("bad_value", codeOf("   "))
        assertEquals("bad_base64", codeOf("meshvpn-invite:not+valid="))
        assertEquals("bad_json", codeOf("""{"version":1} {"extra":true}"""))
        assertEquals("bad_json", codeOf("""{"version":1,"network_id":"$validNetId","device_id":"$validDevId","bundle_token":"$validToken"}"""))
        assertEquals("bad_version", codeOf(validInviteJson(version = 2)))
        assertEquals("bad_length", codeOf(validInviteJson(netId = "abcd")))
        assertEquals("bad_length", codeOf(validInviteJson(devId = "abc")))
        assertEquals("bad_length", codeOf(validInviteJson(token = "AAAA")))
        assertEquals("bad_value", codeOf(validInviteJson(authoritiesJson = "[]")))
        assertEquals(
            "bad_value",
            codeOf(validInviteJson(authoritiesJson = """[{"url":"http://192.0.2.10:8080","webpki":true}]"""))
        )
        assertEquals(
            "bad_fields",
            codeOf(validInviteJson(authoritiesJson = """[{"url":"https://192.0.2.10:8443"}]"""))
        )
        assertEquals(
            "bad_length",
            codeOf(validInviteJson(authoritiesJson = """[{"url":"https://192.0.2.10:8443","pin_id":"1234"}]"""))
        )
    }

    @Test
    fun acceptsWebPkiAuthorityWithoutPin() {
        val json = validInviteJson(
            authoritiesJson = """[{"url":"https://auth.example.invalid/path","webpki":true}]"""
        )
        assertTrue(ImportValidator.validateInvite(json).isSuccess)
    }

    @Test
    fun validatesBundleAndPathsJsonSizesAndContent() {
        assertNotNull(ImportValidator.validateBundleBytes(ByteArray(0)))
        assertNull(ImportValidator.validateBundleBytes(byteArrayOf(0xA1.toByte(), 0x01, 0x02)))
        assertNotNull(ImportValidator.validateBundleBytes(ByteArray(ImportValidator.MAX_BUNDLE_BYTES + 1)))

        assertNotNull(ImportValidator.validatePathsJson(ByteArray(0)))
        assertNotNull(ImportValidator.validatePathsJson("""{"version":1}""".toByteArray()))
        assertNotNull(ImportValidator.validatePathsJson("""{"paths":[]}""".toByteArray()))
        assertNull(ImportValidator.validatePathsJson("""{"version":1,"paths":[{"id":"p1"}]}""".toByteArray()))
    }

    @Test
    fun classifiesImportFiles() {
        assertEquals(
            ImportValidator.ImportKind.BUNDLE_CBOR,
            ImportValidator.classifyImport("bundle.cbor", byteArrayOf(0x01))
        )
        assertEquals(
            ImportValidator.ImportKind.PATHS_JSON,
            ImportValidator.classifyImport("paths.json", "{}".toByteArray())
        )
        assertEquals(
            ImportValidator.ImportKind.INVITE_JSON,
            ImportValidator.classifyImport("invite.txt", "meshvpn-invite:abc".toByteArray())
        )
        assertEquals(
            ImportValidator.ImportKind.INVITE_JSON,
            ImportValidator.classifyImport(
                "file.json",
                """{"bundle_token":"x","authorities":[]}""".toByteArray()
            )
        )
        assertEquals(
            ImportValidator.ImportKind.PATHS_JSON,
            ImportValidator.classifyImport("custom.json", """{"paths":[]}""".toByteArray())
        )
    }

    @Test
    fun redactSecretReplacesMatches() {
        val msg = "failed with token $validToken and foo"
        val redacted = ImportValidator.redactSecret(msg, listOf(validToken, ""))
        assertFalse(redacted.contains(validToken))
        assertTrue(redacted.contains("[REDACTED]"))
    }

    @Test
    fun decodeBase64UrlNoPadStrictRoundTripsAndRejectsNonCanonical() {
        val samples = listOf(
            byteArrayOf(0x00),
            byteArrayOf(0xFF.toByte()),
            byteArrayOf(0xFB.toByte(), 0xEF.toByte()),
            byteArrayOf(0xFB.toByte(), 0xEF.toByte(), 0xFF.toByte()),
            byteArrayOf(0x01, 0x23, 0x45, 0x67, 0x89.toByte(), 0xAB.toByte(), 0xCD.toByte()),
        )
        for (sample in samples) {
            val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(sample)
            val decoded = ImportValidator.decodeBase64UrlNoPadStrict(encoded)
            assertNotNull(decoded)
            assertTrue(sample.contentEquals(decoded))
        }
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict(""))
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict("A"))
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict("AA=="))
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict("AB")) // non-zero 4 trailing pad bits
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict("AAB")) // non-zero 2 trailing pad bits
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict("AA+B")) // standard alphabet '+' rejected
        assertNull(ImportValidator.decodeBase64UrlNoPadStrict("AA/B")) // standard alphabet '/' rejected
    }
}
