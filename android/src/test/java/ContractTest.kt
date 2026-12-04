package com.shbmx.appintegrity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ContractTest {
    @Test
    fun requestHashIsBase64UrlOfSha256() {
        // SHA-256("abc") = ba7816bf...15ad
        assertEquals("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0", requestHash("abc".toByteArray()))
        assertEquals(43, requestHash(ByteArray(1)).length)
    }

    @Test
    fun clientDataIsBounded() {
        assertEquals("hi", String(decodeClientData("aGk=")))
        assertThrows(PluginFailure::class.java) { decodeClientData("") }
        assertThrows(PluginFailure::class.java) { decodeClientData("not base64!") }
    }

    @Test
    fun classicNonceIsChecked() {
        checkClassicNonce("AAAAAAAAAAAAAAAAAAAAAA") // 16 bytes
        assertThrows(PluginFailure::class.java) { checkClassicNonce("AAAA") }
        assertThrows(PluginFailure::class.java) { checkClassicNonce("a+b/AAAAAAAAAAAAAAAAAA==") }
    }

    @Test
    fun errorCodesDependOnTheApi() {
        assertEquals("INVALID_INPUT", pluginCode(Api.STANDARD, -17))
        assertEquals("TRANSIENT", pluginCode(Api.CLASSIC, -17))
        assertEquals("PROVIDER_INVALID", pluginCode(Api.STANDARD, -19))
        assertEquals("PLAY_SERVICES_UNAVAILABLE", pluginCode(Api.STANDARD, -15))
        assertEquals("UNKNOWN", pluginCode(Api.STANDARD, -42))
    }

    @Test
    fun dialogsMapBothWays() {
        assertEquals(5, dialogTypeCode("GET_STRONG_INTEGRITY"))
        assertThrows(PluginFailure::class.java) { dialogTypeCode("NOPE") }
        assertEquals("SUCCESSFUL", dialogResult(3))
        assertEquals("UNAVAILABLE", dialogResult(0))
    }

    @Test
    fun recentEvictsTheOldest() {
        val recent = Recent<Int>(2)
        recent.put("a", 1)
        recent.put("b", 2)
        recent.put("c", 3)
        assertNull(recent.get("a"))
        assertEquals(3, recent.get("c"))
    }
}
