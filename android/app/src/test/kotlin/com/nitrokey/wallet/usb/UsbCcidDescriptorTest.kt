package com.nitrokey.wallet.usb

import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class UsbCcidDescriptorTest {

    private fun buildCcidDescriptor(
        dwFeatures: Long,
        dwMaxCcidMsgLen: Long,
        bLength: Int = 54,
    ): ByteArray {
        val buf = ByteArray(bLength)
        buf[0] = bLength.toByte()
        buf[1] = 0x21.toByte()
        if (bLength >= 48) {
            // dwFeatures at offset 40..44 LE
            buf[40] = (dwFeatures and 0xFF).toByte()
            buf[41] = ((dwFeatures ushr 8) and 0xFF).toByte()
            buf[42] = ((dwFeatures ushr 16) and 0xFF).toByte()
            buf[43] = ((dwFeatures ushr 24) and 0xFF).toByte()
            // dwMaxCCIDMessageLength at offset 44..48 LE
            buf[44] = (dwMaxCcidMsgLen and 0xFF).toByte()
            buf[45] = ((dwMaxCcidMsgLen ushr 8) and 0xFF).toByte()
            buf[46] = ((dwMaxCcidMsgLen ushr 16) and 0xFF).toByte()
            buf[47] = ((dwMaxCcidMsgLen ushr 24) and 0xFF).toByte()
        }
        return buf
    }

    private fun buildInterfaceDescriptor(interfaceClass: Int): ByteArray = byteArrayOf(
        0x09, // bLength
        0x04, // bDescriptorType = INTERFACE
        0x00, // bInterfaceNumber
        0x00, // bAlternateSetting
        0x02, // bNumEndpoints
        interfaceClass.toByte(),
        0x00, // bInterfaceSubClass
        0x00, // bInterfaceProtocol
        0x00, // iInterface
    )

    @Test
    fun `parses valid 54-byte CCID descriptor inside composite USB descriptors`() {
        val hidDesc = byteArrayOf(0x09, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, 0x22, 0x00)
        val ccidDesc = buildCcidDescriptor(
            dwFeatures = 0x000400BA, // Extended APDU exchange (0x00040000) + flags
            dwMaxCcidMsgLen = 65544L,
        )
        val raw = buildInterfaceDescriptor(0x03) + hidDesc +
            buildInterfaceDescriptor(0x0B) + ccidDesc

        val parsed = UsbCcidDescriptorParser.parse(
            rawDescriptors = raw,
            usbVid = UsbCcidDescriptorParser.NITROKEY_HSM2_VID,
            usbPid = UsbCcidDescriptorParser.NITROKEY_HSM2_PID,
            wMaxPacketSize = 64,
        )

        assertEquals(0x20A0, parsed.usbVid)
        assertEquals(0x4230, parsed.usbPid)
        assertEquals(0x000400BAL, parsed.dwFeatures)
        assertEquals(65544L, parsed.dwMaxCcidMessageLength)
        assertEquals(64, parsed.wMaxPacketSize)
        assertTrue(parsed.isExtendedApduExchange)
        assertFalse(parsed.isShortApduExchange)
        assertFalse(parsed.isTpduExchange)
    }

    @Test
    fun `handles unsigned 32-bit dwFeatures and dwMaxCCIDMessageLength with MSB set`() {
        val raw = buildCcidDescriptor(
            dwFeatures = 0x80020000L,
            dwMaxCcidMsgLen = 0x80001000L,
        )
        val parsed = UsbCcidDescriptorParser.parse(raw, 0x20A0, 0x4230, 64)
        assertEquals(0x80020000L, parsed.dwFeatures)
        assertEquals(0x80001000L, parsed.dwMaxCcidMessageLength)
        assertTrue(parsed.isShortApduExchange)
    }

    @Test
    fun `rejects truncated, invalid length, missing 0x21, and tiny dwMaxCCIDMessageLength`() {
        val cases = listOf(
            ByteArray(0),
            byteArrayOf(0x00, 0x21, 0x00), // bLength = 0 (infinite loop guard)
            byteArrayOf(0x01, 0x21), // bLength < 2
            byteArrayOf(0x10, 0x21, 0x00), // bLength exceeds array
            buildInterfaceDescriptor(0x0B) + buildCcidDescriptor(0x00020000L, 271L, bLength = 53),
            buildInterfaceDescriptor(0x0B) + buildCcidDescriptor(0x00020000L, 9L, bLength = 54),
            buildInterfaceDescriptor(0x03) + byteArrayOf(0x09, 0x21, 0, 0, 0, 0, 0, 0, 0),
        )

        for (bad in cases) {
            try {
                UsbCcidDescriptorParser.parse(bad, 0x20A0, 0x4230, 64)
                fail("Expected CcidDescriptorException for bad descriptor of size ${bad.size}")
            } catch (_: CcidDescriptorException) {
                // expected
            }
        }
    }

    @Test
    fun `enforces strict Nitrokey HSM 2 VID PID CCID filtering and intercepts multiple devices`() {
        val otherDevice = UsbDeviceDescriptorCandidate("other", 0x1234, 0x5678, listOf(0x0B))
        val nonCcidSameVidPid = UsbDeviceDescriptorCandidate("hid-only", 0x20A0, 0x4230, listOf(0x03))
        val hsm1 = UsbDeviceDescriptorCandidate("hsm-1", 0x20A0, 0x4230, listOf(0x0B))
        val hsm2 = UsbDeviceDescriptorCandidate("hsm-2", 0x20A0, 0x4230, listOf(0x03, 0x0B))

        assertEquals(
            DeviceSelectionResult.NoDevice,
            UsbCcidDescriptorParser.selectNitrokeyHsmDevice(listOf(otherDevice, nonCcidSameVidPid)),
        )
        assertEquals(
            DeviceSelectionResult.Selected("hsm-1"),
            UsbCcidDescriptorParser.selectNitrokeyHsmDevice(listOf(otherDevice, hsm1)),
        )
        assertEquals(
            DeviceSelectionResult.MultipleDevices,
            UsbCcidDescriptorParser.selectNitrokeyHsmDevice(listOf(hsm1, hsm2)),
        )
    }

    @Test
    fun `permission waiter completes cleanly on grant, deny, detach, cancel, and timeout`() = runTest {
        val wGrant = UsbPermissionWaiter()
        wGrant.completeFromBroadcast(true)
        assertEquals(UsbPermissionOutcome.GRANTED, wGrant.awaitPermission(1_000L))

        val wDeny = UsbPermissionWaiter()
        wDeny.completeFromBroadcast(false)
        assertEquals(UsbPermissionOutcome.DENIED, wDeny.awaitPermission(1_000L))

        val wDetach = UsbPermissionWaiter()
        launch { wDetach.onDetached() }
        assertEquals(UsbPermissionOutcome.DETACHED, wDetach.awaitPermission(1_000L))

        val wCancel = UsbPermissionWaiter()
        launch { wCancel.cancel() }
        assertEquals(UsbPermissionOutcome.CANCELLED, wCancel.awaitPermission(1_000L))

        val wTimeout = UsbPermissionWaiter()
        assertEquals(UsbPermissionOutcome.TIMEOUT, wTimeout.awaitPermission(10L))
    }
}
