package org.meshvpn.android.logic

/**
 * Pure Kotlin validation and address calculation for the TUN interface and
 * upstream DNS configuration passed to androidvpn.Config and VpnService.Builder.
 */
object TunConfigValidator {
    const val DEFAULT_TUN_NAME = "mvtun0"
    const val DEFAULT_TUN_ADDRESS = "198.18.0.1/29"
    const val DEFAULT_DNS_UPSTREAM = "1.1.1.1"
    const val DEFAULT_LOG_LEVEL = "warn"
    const val MAX_TUN_NAME_BYTES = 15
    const val MIN_NON_ZERO_MTU = 1280
    const val MAX_MTU = 9000

    data class ValidatedTunConfig(
        val tunName: String,
        val tunAddressCidr: String,
        val tunHostIp: String,
        val prefixLength: Int,
        val tunDnsServer: String,
        val dnsUpstream: String,
        val mtu: Int,
        val ipv4Only: Boolean,
        val logLevel: String,
    )

    fun validate(
        tunName: String = DEFAULT_TUN_NAME,
        tunAddress: String = DEFAULT_TUN_ADDRESS,
        mtu: Int = 0,
        dnsUpstream: String = DEFAULT_DNS_UPSTREAM,
        ipv4Only: Boolean = true,
        logLevel: String = DEFAULT_LOG_LEVEL,
    ): Result<ValidatedTunConfig> {
        val name = tunName.trim()
        if (name.toByteArray(Charsets.UTF_8).size > MAX_TUN_NAME_BYTES) {
            return Result.failure(
                IllegalArgumentException("TUN name exceeds $MAX_TUN_NAME_BYTES bytes")
            )
        }
        if (mtu != 0 && (mtu < MIN_NON_ZERO_MTU || mtu > MAX_MTU)) {
            return Result.failure(
                IllegalArgumentException("MTU must be 0 or in $MIN_NON_ZERO_MTU..$MAX_MTU")
            )
        }

        val cidr = tunAddress.trim().ifEmpty { DEFAULT_TUN_ADDRESS }
        val parts = cidr.split('/')
        if (parts.size != 2) {
            return Result.failure(
                IllegalArgumentException("Invalid TUN CIDR: expected IPv4 address/prefix")
            )
        }
        val ipInt = parseIpv4(parts[0])
            ?: return Result.failure(IllegalArgumentException("Invalid IPv4 TUN address"))
        val prefix = parts[1].toIntOrNull()
        if (prefix == null || prefix < 0 || prefix > 30) {
            return Result.failure(
                IllegalArgumentException("TUN prefix length must be between 0 and 30")
            )
        }

        val dnsServer = pickTunDnsIp(ipInt, prefix)
            ?: return Result.failure(
                IllegalArgumentException("Cannot pick a TUN DNS address in subnet $cidr")
            )

        val upstream = dnsUpstream.trim().ifEmpty { DEFAULT_DNS_UPSTREAM }
        if (!isValidHostOrHostPort(upstream)) {
            return Result.failure(IllegalArgumentException("Invalid upstream DNS server"))
        }

        val level = logLevel.trim().ifEmpty { DEFAULT_LOG_LEVEL }
        return Result.success(
            ValidatedTunConfig(
                tunName = name,
                tunAddressCidr = "${formatIpv4(ipInt)}/$prefix",
                tunHostIp = formatIpv4(ipInt),
                prefixLength = prefix,
                tunDnsServer = dnsServer,
                dnsUpstream = upstream,
                mtu = mtu,
                ipv4Only = ipv4Only,
                logLevel = level,
            )
        )
    }

    /**
     * Picks an IPv4 address inside the TUN subnet (distinct from the TUN
     * interface address, network address, and broadcast address) to configure
     * on VpnService.Builder.addDnsServer. For 198.18.0.1/29 this returns
     * 198.18.0.3, matching Linux/Windows docs.
     */
    internal fun pickTunDnsIp(hostIp: Long, prefix: Int): String? {
        val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        val network = hostIp and mask
        val broadcast = network or (mask.inv() and 0xFFFFFFFFL)
        val preferred = longArrayOf(network + 3L, network + 2L, network + 1L)
        for (candidate in preferred) {
            if (candidate > network && candidate < broadcast && candidate != hostIp) {
                return formatIpv4(candidate)
            }
        }
        return null
    }

    internal fun parseIpv4(text: String): Long? {
        val octets = text.split('.')
        if (octets.size != 4) return null
        var value = 0L
        for (octet in octets) {
            if (octet.isEmpty() || octet.length > 3) return null
            if (octet.length > 1 && octet[0] == '0') return null
            if (!octet.all { it in '0'..'9' }) return null
            val n = octet.toInt()
            if (n < 0 || n > 255) return null
            value = (value shl 8) or n.toLong()
        }
        return value
    }

    internal fun formatIpv4(value: Long): String {
        val a = (value ushr 24) and 0xFF
        val b = (value ushr 16) and 0xFF
        val c = (value ushr 8) and 0xFF
        val d = value and 0xFF
        return "$a.$b.$c.$d"
    }

    private fun isValidHostOrHostPort(value: String): Boolean {
        if (value.isEmpty() || value.any { it.isWhitespace() || it.code < 0x21 || it.code == 0x7F }) {
            return false
        }
        val colonCount = value.count { it == ':' }
        if (colonCount == 0) {
            return value.isNotEmpty()
        }
        // Bracketed IPv6 literal with optional :port.
        if (value.startsWith('[')) {
            val close = value.indexOf(']')
            if (close <= 1) return false
            val host = value.substring(1, close)
            if (host.isEmpty() || !host.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }) {
                return false
            }
            val rest = value.substring(close + 1)
            if (rest.isEmpty()) return true
            if (!rest.startsWith(':')) return false
            val port = rest.substring(1).toIntOrNull() ?: return false
            return port in 1..65535
        }
        // Bare IPv6 address (multiple colons, no brackets).
        if (colonCount > 1) {
            return value.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' }
        }
        // host:port
        val idx = value.indexOf(':')
        val host = value.substring(0, idx)
        val port = value.substring(idx + 1).toIntOrNull() ?: return false
        return host.isNotEmpty() && port in 1..65535
    }
}
