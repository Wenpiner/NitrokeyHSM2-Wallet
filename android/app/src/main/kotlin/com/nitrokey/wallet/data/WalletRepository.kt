package com.nitrokey.wallet.data

import android.content.Context
import com.nitrokey.wallet.usb.UsbCcidBridge
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext
import uniffi.nitrokey_wallet_core.AccountView
import uniffi.nitrokey_wallet_core.AssetKind
import uniffi.nitrokey_wallet_core.ChainKind
import uniffi.nitrokey_wallet_core.SignTxRequest
import uniffi.nitrokey_wallet_core.TronFeeInput
import uniffi.nitrokey_wallet_core.WalletCoreSession
import uniffi.nitrokey_wallet_core.WalletException
import uniffi.nitrokey_wallet_core.WalletView
import uniffi.nitrokey_wallet_core.estimateTronFee
import uniffi.nitrokey_wallet_core.parseAndValidateAmount
import uniffi.nitrokey_wallet_core.parseKeyId
import uniffi.nitrokey_wallet_core.validateAddress
import java.io.Closeable
import java.io.File
import java.util.concurrent.Executors

data class WalletAccount(
    val keyId: Int,
    val accountName: String,
    val ethAddress: String,
    val tronAddress: String,
    val tags: List<String> = emptyList(),
    val chainTags: Map<String, List<String>> = emptyMap(),
) {
    fun addressFor(chain: WalletChain): String =
        if (chain.isEvm) ethAddress else tronAddress
}

data class WalletSnapshot(
    val deviceId: String?,
    val deviceName: String?,
    val accounts: List<WalletAccount>,
    val lastSyncTimestamp: Long,
    val quarantinedCorruptFile: String? = null,
)

data class HsmConnectionDiagnostics(
    val usbVid: Int,
    val usbPid: Int,
    val atrHex: String,
    val ccidExchangeMode: String,
    val appletSelected: Boolean,
    val pinRetriesRemaining: Int?,
) {
    fun toRedactedReport(): String = buildString {
        appendLine("Nitrokey HSM 2 诊断信息（已脱敏）")
        appendLine("USB VID/PID: 0x%04X:0x%04X".format(usbVid, usbPid))
        appendLine("ATR: ${atrHex.ifBlank { "无" }}")
        appendLine("CCID 交换模式: $ccidExchangeMode")
        appendLine("SmartCard-HSM Applet: ${if (appletSelected) "已选中" else "未找到"}")
        appendLine("剩余 PIN 重试次数: ${pinRetriesRemaining?.toString() ?: "未知"}")
    }.trim()
}

data class TronFeeEstimateUi(
    val estimatedBandwidth: Long,
    val bandwidthBurnSun: Long,
    val energyBurnSun: Long,
    val activationFeeSun: Long,
    val totalFeeSun: Long,
    val exceedsFeeLimitBlock: Boolean,
    val insufficientTrxForFee: Boolean,
)

sealed class WalletActionException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {
    class NoDevice : WalletActionException(
        "未检测到 Nitrokey HSM 2。请先解锁手机再重新插拔 USB，并检查 GrapheneOS 设置 → 安全 → USB-C 端口策略",
    )

    class MultipleDevices : WalletActionException(
        "检测到多台 CCID 设备同时接入，请仅保留一台 Nitrokey HSM 2 后重试",
    )

    class UsbPermissionDenied : WalletActionException(
        "未授予 USB 设备访问权限，请在系统弹窗中点击允许",
    )

    class UsbDisconnected : WalletActionException(
        "Nitrokey HSM 2 已断开连接，已清理当前会话与输入缓冲",
    )

    class UsbCancelled : WalletActionException(
        "硬件操作已取消，设备会话已关闭",
    )

    class UsbTimeout : WalletActionException(
        "USB 通信或授权超时，请重新插拔 Nitrokey HSM 2 后重试",
    )

    class UnsupportedCcidExchangeMode(val dwFeatures: Long) : WalletActionException(
        "不支持的 CCID 交换模式（dwFeatures=0x%08X）".format(dwFeatures),
    )

    class AppletNotFound : WalletActionException(
        "未找到 SmartCard-HSM Applet，请确认插入的是已初始化的 Nitrokey HSM 2",
    )

    class PinNotInitialized : WalletActionException(
        "HSM PIN 尚未初始化，请先在桌面端完成初始化与密钥创建",
    )

    class PinLocked : WalletActionException(
        "User PIN 已被锁定（剩余 0 次），请在桌面端使用 sc-hsm-tool 与 SO-PIN 解锁",
    )

    class FinalTryConfirmationRequired : WalletActionException(
        "仅剩最后 1 次 PIN 重试机会！继续输错将永久锁定 User PIN，请核对后重新输入 PIN 并确认",
    )

    class InvalidPin(val retriesRemaining: Int) : WalletActionException(
        "PIN 错误，剩余重试次数：$retriesRemaining",
    )

    class KeyNotFound : WalletActionException(
        "未在 HSM 中找到匹配的 secp256k1 密钥（请核对 CKA_ID 与 CKA_LABEL）",
    )

    class AmbiguousKeyMatch : WalletActionException(
        "HSM 中存在多个匹配该标签与 CKA_ID 的密钥对象",
    )

    class PublicKeyMismatch : WalletActionException(
        "HSM 返回的公钥与本机缓存不一致，已阻断操作以防密钥错配",
    )

    class DuplicatePublicKey(val existingKeyId: Int) : WalletActionException(
        "当前设备下该公钥已存在于 CKA_ID $existingKeyId，已阻断重复导入",
    )

    class InvalidInput(message: String) : WalletActionException(message)

    class ProtocolError(
        val stage: String,
        val sw: Int?,
        message: String,
    ) : WalletActionException(
        buildString {
            append("[$stage] ")
            if (sw != null) append("SW=%04X ".format(sw))
            append(message)
        },
    )

    class StorageError(message: String) : WalletActionException("本地缓存读写失败：$message")
}

interface WalletGateway : Closeable {
    fun loadWallet(): WalletSnapshot
    fun renameAccount(keyId: Int, nickname: String): WalletAccount
    fun removeAccount(keyId: Int): WalletSnapshot

    fun parseKeyIdInput(input: String): Int
    fun validateAddressInput(chain: WalletChain, address: String): String
    fun parseAndValidateAmountInput(amount: String, decimals: Int): String
    fun estimateTronFeeUi(
        simEnergyUsed: Long,
        accountEnergyRemaining: Long,
        energyFeeSun: Long,
        netFeeSun: Long,
        freeNetRemaining: Long,
        stakedNetRemaining: Long,
        trxBalanceSun: Long,
        transferAmountSun: Long,
        toActivated: Boolean,
        isUsdt: Boolean,
    ): TronFeeEstimateUi

    suspend fun probeHsmDiagnostics(): HsmConnectionDiagnostics

    suspend fun importAccount(
        keyId: Int,
        labelBytes: ByteArray,
        pinBytes: ByteArray,
        nickname: String?,
        allowFinalTry: Boolean,
    ): WalletSnapshot

    suspend fun signTransaction(
        keyId: Int,
        chain: WalletChain,
        asset: WalletAsset,
        to: String,
        amount: String,
        evmPrepared: EvmPreparedTx?,
        tronRefBlock: TronReferenceBlock?,
        labelBytes: ByteArray,
        pinBytes: ByteArray,
        allowFinalTry: Boolean,
    ): PendingSignedTx

    fun cancelActiveUsbOperation()

    fun loadNetworkConfig(): NetworkConfig
    fun saveNetworkConfig(config: NetworkConfig): NetworkConfig
    fun restoreDefaultNetworkConfig(): NetworkConfig

    suspend fun verifyEvmChainId(chain: WalletChain, rpcUrl: String): Long
    suspend fun fetchEvmOverview(chain: WalletChain, address: String): EvmOverview
    suspend fun prepareEvmTxParams(
        chain: WalletChain,
        from: String,
        to: String,
        asset: WalletAsset,
        amountRaw: java.math.BigInteger,
    ): EvmPreparedTx
    suspend fun fetchEthTransactions(address: String): TxHistoryResult
    suspend fun fetchBscTransactions(address: String): TxHistoryResult
    suspend fun fetchTronOverview(address: String): TronOverview
    suspend fun fetchTronPreparedInputs(
        from: String,
        to: String,
        asset: WalletAsset,
        amountRaw: java.math.BigInteger,
    ): TronPreparedInputs
    suspend fun fetchTronNowBlock(): TronReferenceBlock
    suspend fun fetchTronTransactions(address: String): TxHistoryResult
    suspend fun broadcastSignedTx(tx: PendingSignedTx): String
    suspend fun queryTxStatus(chain: WalletChain, txId: String): TxChainStatus

    suspend fun checkLatestAppRelease(
        currentVersionName: String,
        isDebugBuild: Boolean,
    ): AppUpdateCheckResult

    suspend fun downloadAndVerifyAppUpdate(
        release: AppUpdateRelease,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
    ): VerifiedUpdateApk
}

/**
 * Production repository bridging UniFFI [WalletCoreSession], per-operation [UsbCcidBridge]
 * running on a dedicated single-thread USB executor, [NetworkConfigStore], [ChainRpcClient],
 * and [AppUpdateClient].
 *
 * All credential buffers (`pinBytes` and `labelBytes`) are unconditionally zeroized via `.fill(0)`
 * in `finally` blocks, and `FinalTryConfirmationRequired` never triggers any automatic retry.
 */
class WalletRepository(
    context: Context,
    private val networkConfigStore: NetworkConfigStore = NetworkConfigStore(context),
    private val rpcClient: ChainRpcClient = ChainRpcClient(
        configProvider = { networkConfigStore.load() },
    ),
    private val appUpdateClient: AppUpdateClient = AppUpdateClient(),
) : WalletGateway {

    private val appContext = context.applicationContext
    private val usbExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "nitrokey-usb-worker").apply { isDaemon = true }
    }
    private val usbDispatcher: CoroutineDispatcher = usbExecutor.asCoroutineDispatcher()

    @Volatile
    private var activeBridge: UsbCcidBridge? = null

    private val sessionLock = Any()
    private var cachedSession: WalletCoreSession? = null

    private fun session(): WalletCoreSession {
        synchronized(sessionLock) {
            cachedSession?.let { return it }
            val cachePath = File(appContext.filesDir, WALLET_CACHE_FILENAME).absolutePath
            val created = wrapFfi { WalletCoreSession(cachePath) }
            cachedSession = created
            return created
        }
    }

    override fun loadWallet(): WalletSnapshot =
        wrapFfi { session().loadWallet().toSnapshot() }

    override fun renameAccount(keyId: Int, nickname: String): WalletAccount =
        wrapFfi { session().renameAccount(keyId.toUByte(), nickname).toAccount() }

    override fun removeAccount(keyId: Int): WalletSnapshot =
        wrapFfi { session().removeAccount(keyId.toUByte()).toSnapshot() }

    override fun parseKeyIdInput(input: String): Int =
        wrapFfi { parseKeyId(input).toInt() }

    override fun validateAddressInput(chain: WalletChain, address: String): String =
        wrapFfi { validateAddress(chain.toUniFfi(), address) }

    override fun parseAndValidateAmountInput(amount: String, decimals: Int): String =
        wrapFfi { parseAndValidateAmount(amount, decimals.toUByte()) }

    override fun estimateTronFeeUi(
        simEnergyUsed: Long,
        accountEnergyRemaining: Long,
        energyFeeSun: Long,
        netFeeSun: Long,
        freeNetRemaining: Long,
        stakedNetRemaining: Long,
        trxBalanceSun: Long,
        transferAmountSun: Long,
        toActivated: Boolean,
        isUsdt: Boolean,
    ): TronFeeEstimateUi {
        val est = wrapFfi {
            estimateTronFee(
                TronFeeInput(
                    simEnergyUsed = simEnergyUsed.coerceAtLeast(0L).toULong(),
                    accountEnergyRemaining = accountEnergyRemaining.coerceAtLeast(0L).toULong(),
                    energyFeeSun = energyFeeSun.coerceAtLeast(0L).toULong(),
                    netFeeSun = netFeeSun.coerceAtLeast(0L).toULong(),
                    freeNetRemaining = freeNetRemaining.coerceAtLeast(0L).toULong(),
                    stakedNetRemaining = stakedNetRemaining.coerceAtLeast(0L).toULong(),
                    trxBalanceSun = trxBalanceSun.coerceAtLeast(0L).toULong(),
                    transferAmountSun = transferAmountSun.coerceAtLeast(0L).toULong(),
                    toActivated = toActivated,
                    isUsdt = isUsdt,
                ),
            )
        }
        return TronFeeEstimateUi(
            estimatedBandwidth = est.estimatedBandwidth.toLong(),
            bandwidthBurnSun = est.bandwidthBurnSun.toLong(),
            energyBurnSun = est.energyBurnSun.toLong(),
            activationFeeSun = est.activationFeeSun.toLong(),
            totalFeeSun = est.totalFeeSun.toLong(),
            exceedsFeeLimitBlock = est.exceedsFeeLimitBlock,
            insufficientTrxForFee = est.insufficientTrxForFee,
        )
    }

    override suspend fun probeHsmDiagnostics(): HsmConnectionDiagnostics =
        withUsbBridge { bridge ->
            val diag = wrapFfi { session().probeHsmDiagnostics(bridge) }
            HsmConnectionDiagnostics(
                usbVid = diag.usbVid.toInt(),
                usbPid = diag.usbPid.toInt(),
                atrHex = diag.atrHex,
                ccidExchangeMode = diag.ccidExchangeMode,
                appletSelected = diag.appletSelected,
                pinRetriesRemaining = diag.pinRetriesRemaining?.toInt(),
            )
        }

    override suspend fun importAccount(
        keyId: Int,
        labelBytes: ByteArray,
        pinBytes: ByteArray,
        nickname: String?,
        allowFinalTry: Boolean,
    ): WalletSnapshot {
        try {
            return withUsbBridge { bridge ->
                wrapFfi {
                    session().importAccount(
                        usb = bridge,
                        keyId = keyId.toUByte(),
                        keyLabel = labelBytes,
                        pin = pinBytes,
                        nickname = nickname,
                        allowFinalTry = allowFinalTry,
                    ).toSnapshot()
                }
            }
        } finally {
            pinBytes.fill(0)
            labelBytes.fill(0)
        }
    }

    override suspend fun signTransaction(
        keyId: Int,
        chain: WalletChain,
        asset: WalletAsset,
        to: String,
        amount: String,
        evmPrepared: EvmPreparedTx?,
        tronRefBlock: TronReferenceBlock?,
        labelBytes: ByteArray,
        pinBytes: ByteArray,
        allowFinalTry: Boolean,
    ): PendingSignedTx {
        try {
            val request = when (chain) {
                WalletChain.ETH, WalletChain.BSC -> {
                    val prepared = evmPrepared
                        ?: throw WalletActionException.InvalidInput("缺少已锁定的 EVM 手续费参数")
                    SignTxRequest.Eth(
                        chainId = (chain.evmChainId ?: 1L).toULong(),
                        keyId = keyId.toUByte(),
                        to = to,
                        asset = asset.toUniFfi(),
                        amount = amount,
                        nonce = prepared.nonce.toULong(),
                        gasPriceWei = prepared.gasPriceWei.toString(),
                        gasLimit = prepared.gasLimit.toULong(),
                    )
                }

                WalletChain.TRON -> {
                    val ref = tronRefBlock
                        ?: throw WalletActionException.InvalidInput("缺少 TRON 参考区块")
                    SignTxRequest.Tron(
                        keyId = keyId.toUByte(),
                        to = to,
                        asset = asset.toUniFfi(),
                        amount = amount,
                        blockNumber = ref.blockNumber.toULong(),
                        blockIdHex = ref.blockIdHex,
                        blockTimestampMs = ref.blockTimestampMs.toULong(),
                    )
                }
            }

            val signed = withUsbBridge { bridge ->
                wrapFfi {
                    session().signTx(
                        usb = bridge,
                        params = request,
                        keyLabel = labelBytes,
                        pin = pinBytes,
                        allowFinalTry = allowFinalTry,
                    )
                }
            }

            return PendingSignedTx(
                rawTxHex = signed.rawTxHex,
                txId = signed.txId,
                from = signed.from,
                deviceSnMismatchWarning = signed.deviceSnMismatchWarning,
                tronExpirationMs = signed.tronExpirationMs?.toLong(),
                chain = chain,
                asset = asset,
                to = to,
                amount = amount,
            )
        } finally {
            pinBytes.fill(0)
            labelBytes.fill(0)
        }
    }

    override fun cancelActiveUsbOperation() {
        activeBridge?.cancel()
    }

    override fun loadNetworkConfig(): NetworkConfig = networkConfigStore.load()

    override fun saveNetworkConfig(config: NetworkConfig): NetworkConfig =
        networkConfigStore.save(config)

    override fun restoreDefaultNetworkConfig(): NetworkConfig =
        networkConfigStore.restoreDefaults()

    override suspend fun verifyEvmChainId(chain: WalletChain, rpcUrl: String): Long =
        rpcClient.verifyEvmChainId(chain, rpcUrl)

    override suspend fun fetchEvmOverview(chain: WalletChain, address: String): EvmOverview =
        rpcClient.fetchEvmOverview(chain, address)

    override suspend fun prepareEvmTxParams(
        chain: WalletChain,
        from: String,
        to: String,
        asset: WalletAsset,
        amountRaw: java.math.BigInteger,
    ): EvmPreparedTx = rpcClient.prepareEvmTxParams(chain, from, to, asset, amountRaw)

    override suspend fun fetchEthTransactions(address: String): TxHistoryResult =
        rpcClient.fetchEthTransactions(address)

    override suspend fun fetchBscTransactions(address: String): TxHistoryResult =
        rpcClient.fetchBscTransactions(address)

    override suspend fun fetchTronOverview(address: String): TronOverview =
        rpcClient.fetchTronOverview(address)

    override suspend fun fetchTronPreparedInputs(
        from: String,
        to: String,
        asset: WalletAsset,
        amountRaw: java.math.BigInteger,
    ): TronPreparedInputs = rpcClient.fetchTronPreparedInputs(from, to, asset, amountRaw)

    override suspend fun fetchTronNowBlock(): TronReferenceBlock =
        rpcClient.fetchTronNowBlock()

    override suspend fun fetchTronTransactions(address: String): TxHistoryResult =
        rpcClient.fetchTronTransactions(address)

    override suspend fun broadcastSignedTx(tx: PendingSignedTx): String = when (tx.chain) {
        WalletChain.ETH, WalletChain.BSC ->
            rpcClient.broadcastEvmTx(tx.chain, tx.rawTxHex, tx.txId)
        WalletChain.TRON ->
            rpcClient.broadcastTronTx(tx.rawTxHex, tx.txId)
    }

    override suspend fun queryTxStatus(chain: WalletChain, txId: String): TxChainStatus =
        when (chain) {
            WalletChain.ETH, WalletChain.BSC -> rpcClient.queryEvmTxStatus(chain, txId)
            WalletChain.TRON -> rpcClient.queryTronTxStatus(txId)
        }

    override suspend fun checkLatestAppRelease(
        currentVersionName: String,
        isDebugBuild: Boolean,
    ): AppUpdateCheckResult = appUpdateClient.checkLatestRelease(currentVersionName, isDebugBuild)

    override suspend fun downloadAndVerifyAppUpdate(
        release: AppUpdateRelease,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
    ): VerifiedUpdateApk = appUpdateClient.downloadAndVerifyApk(
        release = release,
        updatesDir = File(appContext.cacheDir, "updates"),
        onProgress = onProgress,
    )

    override fun close() {
        cancelActiveUsbOperation()
        synchronized(sessionLock) {
            cachedSession?.close()
            cachedSession = null
        }
        usbExecutor.shutdownNow()
    }

    private suspend fun <T> withUsbBridge(block: (UsbCcidBridge) -> T): T =
        withContext(usbDispatcher) {
            val bridge = UsbCcidBridge(appContext)
            activeBridge = bridge
            try {
                block(bridge)
            } finally {
                if (activeBridge === bridge) {
                    activeBridge = null
                }
                bridge.close()
            }
        }

    private inline fun <T> wrapFfi(block: () -> T): T =
        try {
            block()
        } catch (e: WalletException) {
            throw mapWalletException(e)
        }

    companion object {
        private const val WALLET_CACHE_FILENAME = "wallet_cache.json"

        internal fun mapWalletException(e: WalletException): WalletActionException = when (e) {
            is WalletException.NoDevice -> WalletActionException.NoDevice()
            is WalletException.MultipleDevices -> WalletActionException.MultipleDevices()
            is WalletException.UsbPermissionDenied -> WalletActionException.UsbPermissionDenied()
            is WalletException.UsbDisconnected -> WalletActionException.UsbDisconnected()
            is WalletException.UsbCancelled -> WalletActionException.UsbCancelled()
            is WalletException.UsbTimeout -> WalletActionException.UsbTimeout()
            is WalletException.UnsupportedCcidExchangeMode ->
                WalletActionException.UnsupportedCcidExchangeMode(e.dwFeatures.toLong())
            is WalletException.AppletNotFound -> WalletActionException.AppletNotFound()
            is WalletException.PinNotInitialized -> WalletActionException.PinNotInitialized()
            is WalletException.PinLocked -> WalletActionException.PinLocked()
            is WalletException.FinalTryConfirmationRequired ->
                WalletActionException.FinalTryConfirmationRequired()
            is WalletException.InvalidPin ->
                WalletActionException.InvalidPin(e.retriesRemaining.toInt())
            is WalletException.KeyNotFound -> WalletActionException.KeyNotFound()
            is WalletException.AmbiguousKeyMatch -> WalletActionException.AmbiguousKeyMatch()
            is WalletException.PublicKeyMismatch -> WalletActionException.PublicKeyMismatch()
            is WalletException.DuplicatePublicKey ->
                WalletActionException.DuplicatePublicKey(e.existingKeyId.toInt())
            is WalletException.InvalidInput -> WalletActionException.InvalidInput(e.detail)
            is WalletException.ProtocolException ->
                WalletActionException.ProtocolError(e.stage, e.sw?.toInt(), e.detail)
            is WalletException.StorageException -> WalletActionException.StorageError(e.detail)
        }

        private fun WalletView.toSnapshot(): WalletSnapshot = WalletSnapshot(
            deviceId = deviceId,
            deviceName = deviceName,
            accounts = accounts.map { it.toAccount() },
            lastSyncTimestamp = lastSyncTimestamp.toLong(),
            quarantinedCorruptFile = quarantinedCorruptFile,
        )

        private fun AccountView.toAccount(): WalletAccount = WalletAccount(
            keyId = keyId.toInt(),
            accountName = accountName,
            ethAddress = ethAddress,
            tronAddress = tronAddress,
            tags = tags,
            chainTags = chainTags,
        )

        private fun WalletChain.toUniFfi(): ChainKind = when (this) {
            WalletChain.ETH -> ChainKind.ETH
            WalletChain.BSC -> ChainKind.BSC
            WalletChain.TRON -> ChainKind.TRON
        }

        private fun WalletAsset.toUniFfi(): AssetKind = when (this) {
            WalletAsset.NATIVE -> AssetKind.NATIVE
            WalletAsset.USDT -> AssetKind.USDT
        }
    }
}
