package org.meshvpn.android.logic

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TunConfigValidatorTest {
    @Test
    fun defaultsMatchAndroidVpnGo() {
        val res = TunConfigValidator.validate()
        assertTrue(res.isSuccess)
        val cfg = res.getOrThrow()
        assertEquals("mvtun0", cfg.tunName)
        assertEquals("198.18.0.1/29", cfg.tunAddressCidr)
        assertEquals("198.18.0.1", cfg.tunHostIp)
        assertEquals(29, cfg.prefixLength)
        assertEquals("198.18.0.3", cfg.tunDnsServer)
        assertEquals("1.1.1.1", cfg.dnsUpstream)
        assertEquals(0, cfg.mtu)
        assertTrue(cfg.ipv4Only)
        assertEquals("warn", cfg.logLevel)
    }

    @Test
    fun slash30PicksPeerAddressForDns() {
        val res = TunConfigValidator.validate(tunAddress = "198.18.0.1/30")
        assertTrue(res.isSuccess)
        assertEquals("198.18.0.2", res.getOrThrow().tunDnsServer)
    }

    @Test
    fun rejectsInvalidTunConfigs() {
        assertTrue(TunConfigValidator.validate(tunName = "this-name-is-too-long").isFailure)
        assertTrue(TunConfigValidator.validate(tunAddress = "not-a-cidr").isFailure)
        assertTrue(TunConfigValidator.validate(tunAddress = "198.18.0.1/31").isFailure)
        assertTrue(TunConfigValidator.validate(tunAddress = "2001:db8::1/64").isFailure)
        assertTrue(TunConfigValidator.validate(tunAddress = "198.18.0.256/29").isFailure)
        assertTrue(TunConfigValidator.validate(tunAddress = "198.18.0.01/29").isFailure)
        assertTrue(TunConfigValidator.validate(mtu = -1).isFailure)
        assertTrue(TunConfigValidator.validate(mtu = 500).isFailure)
        assertTrue(TunConfigValidator.validate(mtu = 9001).isFailure)
        assertTrue(TunConfigValidator.validate(dnsUpstream = "1.1.1.1:0").isFailure)
        assertTrue(TunConfigValidator.validate(dnsUpstream = "1.1.1.1:70000").isFailure)
        assertTrue(TunConfigValidator.validate(dnsUpstream = "bad host").isFailure)
    }

    @Test
    fun acceptsValidMtuAndDnsFormats() {
        assertTrue(TunConfigValidator.validate(mtu = 1280).isSuccess)
        assertTrue(TunConfigValidator.validate(mtu = 1420).isSuccess)
        assertTrue(TunConfigValidator.validate(mtu = 9000).isSuccess)
        assertTrue(TunConfigValidator.validate(dnsUpstream = "198.51.100.53:53").isSuccess)
        assertTrue(TunConfigValidator.validate(dnsUpstream = "[2001:db8::53]:53").isSuccess)
        assertTrue(TunConfigValidator.validate(dnsUpstream = "2001:db8::53").isSuccess)
    }
}
