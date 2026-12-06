package com.nitrokey.wallet.usb

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import kotlinx.coroutines.runBlocking
import uniffi.nitrokey_wallet_core.CcidDescriptorInfo
import uniffi.nitrokey_wallet_core.UsbBulkTransport
import uniffi.nitrokey_wallet_core.UsbIoException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Per-operation Android USB-C OTG CCID bulk bridge implementing UniFFI [UsbBulkTransport].
 * Contains zero APDU or CCID state machine logic; delegates descriptor parsing and device
 * selection to [UsbCcidDescriptorParser]. Must be driven exclusively on the single-thread
 * USB executor to avoid cross-thread UsbDeviceConnection MTE races.
 */
class UsbCcidBridge(
    context: Context,
) : UsbBulkTransport {

    private val appContext = context.applicationContext
    private val usbManager = appContext.getSystemService(Context.USB_SERVICE) as UsbManager

    private val detached = AtomicBoolean(false)
    private val cancelled = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private val receiverRegistered = AtomicBoolean(false)

    private var activeDevice: UsbDevice? = null
    private var ccidInterface: UsbInterface? = null
    private var connection: UsbDeviceConnection? = null
    private var endpointIn: UsbEndpoint? = null
    private var endpointOut: UsbEndpoint? = null
    private var permissionWaiter: UsbPermissionWaiter? = null

    private val actionUsbPermission = "${appContext.packageName}.USB_PERMISSION.${nextRequestId.incrementAndGet()}"

    private val usbReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                actionUsbPermission -> {
                    val eventDevice = IntentCompat.getParcelableExtra(
                        intent,
                        UsbManager.EXTRA_DEVICE,
                        UsbDevice::class.java,
                    )
                    val target = activeDevice
                    if (target == null || eventDevice == null || eventDevice.deviceId == target.deviceId) {
                        val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                        permissionWaiter?.completeFromBroadcast(granted)
                    }
                }

                UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                    val detachedDevice = IntentCompat.getParcelableExtra(
                        intent,
                        UsbManager.EXTRA_DEVICE,
                        UsbDevice::class.java,
                    )
                    val target = activeDevice
                    if (target != null && detachedDevice != null && detachedDevice.deviceId == target.deviceId) {
                        detached.set(true)
                        permissionWaiter?.onDetached()
                    }
                }
            }
        }
    }

    /**
     * Thread-safe user cancellation trigger. Causes Rust CCID polling to exit cleanly and
     * cancels any in-flight USB permission prompt. Does NOT block [bulkIn]/[bulkOut] during
     * Rust `Drop` so `IccPowerOff` always executes unless physically detached.
     */
    fun cancel() {
        cancelled.set(true)
        permissionWaiter?.cancel()
    }

    override fun descriptors(): CcidDescriptorInfo {
        if (closed.get() || detached.get()) {
            throw UsbIoException.Disconnected()
        }
        val (device, conn, epOut) = ensureOpened()
        val rawDescriptors = conn.rawDescriptors
            ?: throw UsbIoException.IoFailure("无法读取 USB 原始描述符")
        val parsed = try {
            UsbCcidDescriptorParser.parse(
                rawDescriptors = rawDescriptors,
                usbVid = device.vendorId,
                usbPid = device.productId,
                wMaxPacketSize = epOut.maxPacketSize,
            )
        } catch (e: CcidDescriptorException) {
            throw UsbIoException.IoFailure(e.message ?: "USB CCID 描述符无效")
        }
        return CcidDescriptorInfo(
            usbVid = parsed.usbVid.toUShort(),
            usbPid = parsed.usbPid.toUShort(),
            dwFeatures = parsed.dwFeatures.toUInt(),
            dwMaxCcidMessageLength = parsed.dwMaxCcidMessageLength.toUInt(),
            wMaxPacketSize = parsed.wMaxPacketSize.toUShort(),
        )
    }

    override fun bulkOut(data: ByteArray, timeoutMs: UInt) {
        if (detached.get()) throw UsbIoException.Disconnected()
        val conn = connection ?: throw UsbIoException.Disconnected()
        val epOut = endpointOut ?: throw UsbIoException.Disconnected()

        val written = conn.bulkTransfer(epOut, data, data.size, timeoutMs.toInt())
        if (detached.get()) throw UsbIoException.Disconnected()
        if (written < 0) {
            if (!isTargetDevicePresent()) {
                detached.set(true)
                throw UsbIoException.Disconnected()
            }
            throw UsbIoException.Timeout()
        }
        if (written != data.size) {
            throw UsbIoException.IoFailure("USB Bulk-OUT 写入不完整：$written / ${data.size}")
        }
    }

    override fun bulkIn(maxLen: UInt, timeoutMs: UInt): ByteArray {
        // Deliberately checks ONLY physical detachment (never user cancellation), so Rust Drop
        // can complete its short-timeout IccPowerOff (0x63) handshake.
        if (detached.get()) throw UsbIoException.Disconnected()
        val conn = connection ?: throw UsbIoException.Disconnected()
        val epIn = endpointIn ?: throw UsbIoException.Disconnected()

        val len = maxLen.toInt().coerceAtLeast(1)
        val buffer = ByteArray(len)
        val read = conn.bulkTransfer(epIn, buffer, buffer.size, timeoutMs.toInt())
        if (detached.get()) throw UsbIoException.Disconnected()
        if (read < 0) {
            if (!isTargetDevicePresent()) {
                detached.set(true)
                throw UsbIoException.Disconnected()
            }
            throw UsbIoException.Timeout()
        }
        return if (read == 0) ByteArray(0) else buffer.copyOf(read)
    }

    override fun isCancelled(): Boolean = cancelled.get()

    override fun closeTransport() {
        close()
    }

    fun close() {
        if (!closed.compareAndSet(false, true)) return
        permissionWaiter?.cancel()
        permissionWaiter = null

        if (receiverRegistered.compareAndSet(true, false)) {
            try {
                appContext.unregisterReceiver(usbReceiver)
            } catch (_: IllegalArgumentException) {
            }
        }

        val conn = connection
        val iface = ccidInterface
        connection = null
        ccidInterface = null
        endpointIn = null
        endpointOut = null
        activeDevice = null

        if (conn != null) {
            if (iface != null) {
                try {
                    conn.releaseInterface(iface)
                } catch (_: Exception) {
                }
            }
            try {
                conn.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun ensureOpened(): Triple<UsbDevice, UsbDeviceConnection, UsbEndpoint> {
        val existingConn = connection
        val existingDevice = activeDevice
        val existingOut = endpointOut
        if (existingConn != null && existingDevice != null && existingOut != null) {
            return Triple(existingDevice, existingConn, existingOut)
        }

        val candidates = usbManager.deviceList.values.map { dev ->
            val classes = (0 until dev.interfaceCount).map { idx -> dev.getInterface(idx).interfaceClass }
            UsbDeviceDescriptorCandidate(
                device = dev,
                vendorId = dev.vendorId,
                productId = dev.productId,
                interfaceClasses = classes,
            )
        }

        val selectedDevice = when (val selection = UsbCcidDescriptorParser.selectNitrokeyHsmDevice(candidates)) {
            is DeviceSelectionResult.Selected -> selection.device
            DeviceSelectionResult.NoDevice -> throw UsbIoException.NoDevice()
            DeviceSelectionResult.MultipleDevices -> throw UsbIoException.MultipleDevices()
        }

        activeDevice = selectedDevice
        registerReceiverIfNeeded()

        if (!usbManager.hasPermission(selectedDevice)) {
            if (cancelled.get()) throw UsbIoException.Cancelled()
            if (detached.get()) throw UsbIoException.Disconnected()

            val waiter = UsbPermissionWaiter()
            permissionWaiter = waiter

            val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
            val permIntent = PendingIntent.getBroadcast(
                appContext,
                nextRequestId.incrementAndGet(),
                Intent(actionUsbPermission).setPackage(appContext.packageName),
                flags,
            )
            usbManager.requestPermission(selectedDevice, permIntent)

            val outcome = runBlocking {
                waiter.awaitPermission(UsbCcidDescriptorParser.USB_PERMISSION_TIMEOUT_MS)
            }
            permissionWaiter = null

            when (outcome) {
                UsbPermissionOutcome.GRANTED -> Unit
                UsbPermissionOutcome.DENIED -> throw UsbIoException.PermissionDenied()
                UsbPermissionOutcome.DETACHED -> {
                    detached.set(true)
                    throw UsbIoException.Disconnected()
                }
                UsbPermissionOutcome.CANCELLED -> throw UsbIoException.Cancelled()
                UsbPermissionOutcome.TIMEOUT -> throw UsbIoException.Timeout()
            }
        }

        if (detached.get()) throw UsbIoException.Disconnected()
        if (cancelled.get()) throw UsbIoException.Cancelled()

        val iface = findCcidInterface(selectedDevice)
            ?: throw UsbIoException.IoFailure("未找到 CCID (0x0B) 接口")
        val (epIn, epOut) = findBulkEndpoints(iface)
            ?: throw UsbIoException.IoFailure("未找到 CCID Bulk-IN/OUT 端点")

        val conn = usbManager.openDevice(selectedDevice)
            ?: throw UsbIoException.IoFailure("无法打开 Nitrokey HSM 2 USB 设备连接")
        if (!conn.claimInterface(iface, true)) {
            conn.close()
            throw UsbIoException.IoFailure("无法独占声明 CCID 接口")
        }

        ccidInterface = iface
        endpointIn = epIn
        endpointOut = epOut
        connection = conn

        return Triple(selectedDevice, conn, epOut)
    }

    private fun registerReceiverIfNeeded() {
        if (receiverRegistered.compareAndSet(false, true)) {
            val filter = IntentFilter().apply {
                addAction(actionUsbPermission)
                addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
            }
            ContextCompat.registerReceiver(
                appContext,
                usbReceiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }
    }

    private fun isTargetDevicePresent(): Boolean {
        val target = activeDevice ?: return false
        return usbManager.deviceList.values.any { it.deviceId == target.deviceId }
    }

    private fun findCcidInterface(device: UsbDevice): UsbInterface? {
        for (i in 0 until device.interfaceCount) {
            val iface = device.getInterface(i)
            if (iface.interfaceClass == UsbCcidDescriptorParser.USB_CLASS_CCID) {
                return iface
            }
        }
        return null
    }

    private fun findBulkEndpoints(iface: UsbInterface): Pair<UsbEndpoint, UsbEndpoint>? {
        var inEp: UsbEndpoint? = null
        var outEp: UsbEndpoint? = null
        for (i in 0 until iface.endpointCount) {
            val ep = iface.getEndpoint(i)
            if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (ep.direction == UsbConstants.USB_DIR_IN) {
                    inEp = ep
                } else if (ep.direction == UsbConstants.USB_DIR_OUT) {
                    outEp = ep
                }
            }
        }
        return if (inEp != null && outEp != null) Pair(inEp, outEp) else null
    }

    companion object {
        private val nextRequestId = AtomicInteger(100)
    }
}
