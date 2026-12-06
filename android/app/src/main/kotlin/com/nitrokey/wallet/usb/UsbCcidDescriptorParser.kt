package com.nitrokey.wallet.usb

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Pure Kotlin USB CCID class descriptor (0x21) parser and device/permission coordination helpers.
 * Designed to have zero Android framework or UniFFI dependencies so JVM unit tests can verify
 * descriptor layout, boundary checks, multi-device rejection, and permission/detach handling.
 */
object UsbCcidDescriptorParser {
    const val NITROKEY_HSM2_VID = 0x20A0 // 8352
    const val NITROKEY_HSM2_PID = 0x4230 // 16944
    const val USB_CLASS_CCID = 0x0B

    const val USB_DESC_TYPE_INTERFACE = 0x04
    const val USB_DESC_TYPE_CCID = 0x21

    const val CCID_DESCRIPTOR_MIN_LENGTH = 54
    const val CCID_OFFSET_DW_FEATURES = 40
    const val CCID_OFFSET_DW_MAX_CCID_MESSAGE_LENGTH = 44
    const val CCID_MIN_MESSAGE_LENGTH = 10L

    const val USB_PERMISSION_TIMEOUT_MS = 30_000L

    fun parse(
        rawDescriptors: ByteArray,
        usbVid: Int,
        usbPid: Int,
        wMaxPacketSize: Int,
    ): ParsedCcidDescriptor {
        if (rawDescriptors.isEmpty()) {
            throw CcidDescriptorException("USB rawDescriptors is empty")
        }
        if (usbVid !in 0..0xFFFF || usbPid !in 0..0xFFFF) {
            throw CcidDescriptorException("Invalid USB VID/PID: $usbVid:$usbPid")
        }
        if (wMaxPacketSize <= 0 || wMaxPacketSize > 0xFFFF) {
            throw CcidDescriptorException("Invalid Bulk endpoint wMaxPacketSize: $wMaxPacketSize")
        }

        var offset = 0
        var sawInterfaceDescriptor = false
        var currentInterfaceClass = -1

        while (offset < rawDescriptors.size) {
            if (offset + 2 > rawDescriptors.size) {
                throw CcidDescriptorException("Truncated USB descriptor header at offset $offset")
            }
            val bLength = rawDescriptors[offset].toInt() and 0xFF
            if (bLength < 2 || offset + bLength > rawDescriptors.size) {
                throw CcidDescriptorException(
                    "Invalid USB descriptor length $bLength at offset $offset (total=${rawDescriptors.size})",
                )
            }
            val bDescriptorType = rawDescriptors[offset + 1].toInt() and 0xFF

            if (bDescriptorType == USB_DESC_TYPE_INTERFACE) {
                if (bLength < 9) {
                    throw CcidDescriptorException("Truncated USB interface descriptor: length=$bLength")
                }
                sawInterfaceDescriptor = true
                currentInterfaceClass = rawDescriptors[offset + 5].toInt() and 0xFF
            } else if (bDescriptorType == USB_DESC_TYPE_CCID) {
                // In composite USB descriptors, HID interfaces also use descriptor type 0x21.
                // If interface descriptors were seen, only inspect 0x21 under CCID class 0x0B.
                if (!sawInterfaceDescriptor || currentInterfaceClass == USB_CLASS_CCID) {
                    if (bLength < CCID_DESCRIPTOR_MIN_LENGTH) {
                        throw CcidDescriptorException(
                            "CCID class descriptor (0x21) too short: expected >= $CCID_DESCRIPTOR_MIN_LENGTH, got $bLength",
                        )
                    }
                    val dwFeatures = readU32Le(rawDescriptors, offset + CCID_OFFSET_DW_FEATURES)
                    val dwMaxCcidMessageLength = readU32Le(
                        rawDescriptors,
                        offset + CCID_OFFSET_DW_MAX_CCID_MESSAGE_LENGTH,
                    )
                    if (dwMaxCcidMessageLength < CCID_MIN_MESSAGE_LENGTH) {
                        throw CcidDescriptorException(
                            "Invalid dwMaxCCIDMessageLength: $dwMaxCcidMessageLength (< $CCID_MIN_MESSAGE_LENGTH)",
                        )
                    }
                    return ParsedCcidDescriptor(
                        usbVid = usbVid,
                        usbPid = usbPid,
                        dwFeatures = dwFeatures,
                        dwMaxCcidMessageLength = dwMaxCcidMessageLength,
                        wMaxPacketSize = wMaxPacketSize,
                    )
                }
            }

            offset += bLength
        }

        throw CcidDescriptorException("CCID class descriptor (0x21) under interface class 0x0B not found")
    }

    fun <T> selectNitrokeyHsmDevice(
        candidates: List<UsbDeviceDescriptorCandidate<T>>,
    ): DeviceSelectionResult<T> {
        val matches = candidates.filter { candidate ->
            candidate.vendorId == NITROKEY_HSM2_VID &&
                candidate.productId == NITROKEY_HSM2_PID &&
                candidate.interfaceClasses.contains(USB_CLASS_CCID)
        }
        return when (matches.size) {
            0 -> DeviceSelectionResult.NoDevice
            1 -> DeviceSelectionResult.Selected(matches[0].device)
            else -> DeviceSelectionResult.MultipleDevices
        }
    }

    internal fun readU32Le(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = (buf[offset + 1].toLong() and 0xFFL) shl 8
        val b2 = (buf[offset + 2].toLong() and 0xFFL) shl 16
        val b3 = (buf[offset + 3].toLong() and 0xFFL) shl 24
        return b0 or b1 or b2 or b3
    }
}

class CcidDescriptorException(message: String) : IllegalArgumentException(message)

data class ParsedCcidDescriptor(
    val usbVid: Int,
    val usbPid: Int,
    val dwFeatures: Long,
    val dwMaxCcidMessageLength: Long,
    val wMaxPacketSize: Int,
) {
    val exchangeLevelMask: Long get() = dwFeatures and 0x00070000L
    val isTpduExchange: Boolean get() = exchangeLevelMask == 0x00010000L
    val isShortApduExchange: Boolean get() = exchangeLevelMask == 0x00020000L
    val isExtendedApduExchange: Boolean get() = exchangeLevelMask == 0x00040000L
}

data class UsbDeviceDescriptorCandidate<T>(
    val device: T,
    val vendorId: Int,
    val productId: Int,
    val interfaceClasses: List<Int>,
)

sealed class DeviceSelectionResult<out T> {
    data class Selected<T>(val device: T) : DeviceSelectionResult<T>()
    data object NoDevice : DeviceSelectionResult<Nothing>()
    data object MultipleDevices : DeviceSelectionResult<Nothing>()
}

enum class UsbPermissionOutcome {
    GRANTED,
    DENIED,
    DETACHED,
    CANCELLED,
    TIMEOUT,
}

class UsbPermissionWaiter {
    private val deferred = CompletableDeferred<UsbPermissionOutcome>()

    fun completeFromBroadcast(granted: Boolean) {
        deferred.complete(
            if (granted) UsbPermissionOutcome.GRANTED else UsbPermissionOutcome.DENIED,
        )
    }

    fun onDetached() {
        deferred.complete(UsbPermissionOutcome.DETACHED)
    }

    fun cancel() {
        deferred.complete(UsbPermissionOutcome.CANCELLED)
    }

    suspend fun awaitPermission(
        timeoutMs: Long = UsbCcidDescriptorParser.USB_PERMISSION_TIMEOUT_MS,
    ): UsbPermissionOutcome =
        withTimeoutOrNull(timeoutMs) { deferred.await() } ?: UsbPermissionOutcome.TIMEOUT
}
