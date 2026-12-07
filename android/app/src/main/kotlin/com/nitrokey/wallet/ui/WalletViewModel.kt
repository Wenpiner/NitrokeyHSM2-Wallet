package com.nitrokey.wallet.ui

import android.content.Context
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.createSavedStateHandle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.CreationExtras
import com.nitrokey.wallet.BuildConfig
import com.nitrokey.wallet.data.AppUpdateCheckResult
import com.nitrokey.wallet.data.AppUpdateClient
import com.nitrokey.wallet.data.AppUpdateException
import com.nitrokey.wallet.data.AppUpdateRelease
import com.nitrokey.wallet.data.ChainConstants
import com.nitrokey.wallet.data.ChainRpcException
import com.nitrokey.wallet.data.EvmOverview
import com.nitrokey.wallet.data.EvmPreparedTx
import com.nitrokey.wallet.data.HsmConnectionDiagnostics
import com.nitrokey.wallet.data.NetworkConfig
import com.nitrokey.wallet.data.NetworkConfigStore
import com.nitrokey.wallet.data.PendingSignedTx
import com.nitrokey.wallet.data.TronFeeEstimateUi
import com.nitrokey.wallet.data.TronOverview
import com.nitrokey.wallet.data.TxChainStatus
import com.nitrokey.wallet.data.TxRecord
import com.nitrokey.wallet.data.WalletAccount
import com.nitrokey.wallet.data.WalletActionException
import com.nitrokey.wallet.data.WalletAsset
import com.nitrokey.wallet.data.WalletChain
import com.nitrokey.wallet.data.WalletGateway
import com.nitrokey.wallet.data.WalletRepository
import com.nitrokey.wallet.data.WalletSnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.math.BigDecimal
import java.math.BigInteger
import java.math.RoundingMode

sealed class AsyncLoadState<out T> {
    data object Idle : AsyncLoadState<Nothing>()
    data object Loading : AsyncLoadState<Nothing>()
    data class Success<T>(val data: T, val partial: Boolean = false) : AsyncLoadState<T>()
    data class Error(val message: String, val isPermissionDenied: Boolean = false) : AsyncLoadState<Nothing>()
}

data class ChainBalanceSummary(
    val nativeRaw: BigInteger,
    val usdtRaw: BigInteger,
    val nativeDecimals: Int,
    val usdtDecimals: Int,
    val nativeSymbol: String,
    val tronOverview: TronOverview? = null,
    val evmOverview: EvmOverview? = null,
)

data class PreparedTransfer(
    val keyId: Int,
    val chain: WalletChain,
    val asset: WalletAsset,
    val from: String,
    val to: String,
    val amount: String,
    val feeSummaryText: String,
    val warningText: String? = null,
    val evmPrepared: EvmPreparedTx? = null,
    val tronEstimate: TronFeeEstimateUi? = null,
)

sealed class BroadcastStatus {
    data object Idle : BroadcastStatus()
    data object Broadcasting : BroadcastStatus()
    data class Success(val txId: String) : BroadcastStatus()
    data class Timeout(val message: String) : BroadcastStatus()
    data class Error(val message: String, val isPermissionDenied: Boolean = false) : BroadcastStatus()
}

sealed class AppUpdateState {
    data object Idle : AppUpdateState()
    data object Checking : AppUpdateState()
    data class UpToDate(val latestTag: String, val releaseUrl: String) : AppUpdateState()
    data class Available(val release: AppUpdateRelease) : AppUpdateState()
    data class Downloading(
        val release: AppUpdateRelease,
        val downloadedBytes: Long,
        val totalBytes: Long,
    ) : AppUpdateState()
    data class ReadyToInstall(
        val release: AppUpdateRelease,
        val apkFilePath: String,
        val sha256Hex: String,
    ) : AppUpdateState()
    data class Error(val message: String, val releaseUrl: String) : AppUpdateState()
}

data class WalletUiState(
    val wallet: WalletSnapshot? = null,
    val selectedChain: WalletChain = WalletChain.ETH,
    val usbReadyHint: String? = null,
    val quarantinedCorruptFileBanner: String? = null,
    val deviceSwitchNotice: String? = null,

    // Watch-only caches keyed by "${chain.name}:$address"
    val overviews: Map<String, AsyncLoadState<ChainBalanceSummary>> = emptyMap(),
    val txHistories: Map<String, AsyncLoadState<List<TxRecord>>> = emptyMap(),

    // Import form state (cleared on submit and onStop)
    val importKeyIdText: String = "",
    val importLabel: String = "",
    val importPin: String = "",
    val importNickname: String = "",
    val importBusy: Boolean = false,
    val importError: String? = null,
    val importFinalTryRequired: Boolean = false,
    val importFinalTryAck: Boolean = false,
    val importSuccessNotice: String? = null,

    // Account detail state
    val accountEditBusy: Boolean = false,
    val accountEditError: String? = null,

    // Transfer form state (preserved across onStop)
    val transferAccountKeyId: Int? = null,
    val transferChain: WalletChain = WalletChain.ETH,
    val transferAsset: WalletAsset = WalletAsset.NATIVE,
    val transferTo: String = "",
    val transferAmount: String = "",
    val prepareBusy: Boolean = false,
    val transferError: String? = null,
    val preparedTransfer: PreparedTransfer? = null,

    // Sign auth state (PIN/label cleared on submit and onStop)
    val signLabel: String = "",
    val signPin: String = "",
    val signBusy: Boolean = false,
    val signError: String? = null,
    val signFinalTryRequired: Boolean = false,
    val signFinalTryAck: Boolean = false,

    // Broadcast & on-chain check
    val broadcastStatus: BroadcastStatus = BroadcastStatus.Idle,
    val txStatusCheckBusy: Boolean = false,
    val txChainStatusMessage: String? = null,

    // Settings & diagnostics
    val networkConfig: NetworkConfig = NetworkConfig(),
    val settingsSaving: Boolean = false,
    val settingsMessage: String? = null,
    val settingsError: String? = null,
    val diagnosticsBusy: Boolean = false,
    val diagnosticsResult: HsmConnectionDiagnostics? = null,
    val diagnosticsError: String? = null,

    // In-app GitHub Releases updater
    val appUpdateState: AppUpdateState = AppUpdateState.Idle,
)

class WalletViewModel(
    private val savedStateHandle: SavedStateHandle,
    private val gateway: WalletGateway,
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        WalletUiState(
            networkConfig = runCatching { gateway.loadNetworkConfig() }.getOrDefault(NetworkConfig()),
        ),
    )
    val uiState: StateFlow<WalletUiState> = _uiState.asStateFlow()

    val pendingSignedTx: StateFlow<PendingSignedTx?> =
        savedStateHandle.getStateFlow(KEY_PENDING_SIGNED_TX, null)

    private var watchOnlyRefreshJob: Job? = null
    private var appUpdateJob: Job? = null

    init {
        loadCachedWallet()
    }

    fun loadCachedWallet() {
        try {
            val snapshot = gateway.loadWallet()
            _uiState.update { state ->
                state.copy(
                    wallet = snapshot,
                    quarantinedCorruptFileBanner = snapshot.quarantinedCorruptFile,
                )
            }
        } catch (e: Exception) {
            _uiState.update { it.copy(importError = e.message ?: "加载本地钱包缓存失败") }
        }
    }

    fun selectChain(chain: WalletChain) {
        _uiState.update { it.copy(selectedChain = chain) }
        refreshAllBalancesForSelectedChain()
    }

    fun notifyUsbAttached() {
        _uiState.update { it.copy(usbReadyHint = "检测到 Nitrokey HSM 2 已接入 USB-C") }
    }

    fun dismissUsbReadyHint() {
        _uiState.update { it.copy(usbReadyHint = null) }
    }

    fun dismissCorruptBanner() {
        _uiState.update { it.copy(quarantinedCorruptFileBanner = null) }
    }

    fun dismissDeviceSwitchNotice() {
        _uiState.update { it.copy(deviceSwitchNotice = null) }
    }

    fun dismissImportSuccessNotice() {
        _uiState.update { it.copy(importSuccessNotice = null) }
    }

    /**
     * Called from MainActivity.onStop() on the main thread. Must never block.
     * Clears uncommitted PIN and CKA_LABEL buffers while retaining transfer recipient and amount.
     */
    fun clearUncommittedCredentialsOnStop() {
        _uiState.update { state ->
            state.copy(
                importLabel = "",
                importPin = "",
                importFinalTryAck = false,
                signLabel = "",
                signPin = "",
                signFinalTryAck = false,
            )
        }
    }

    fun onEnterTransferScreen(keyId: Int? = null, initialChain: WalletChain? = null) {
        watchOnlyRefreshJob?.cancel()
        watchOnlyRefreshJob = null
        _uiState.update { state ->
            val accounts = state.wallet?.accounts.orEmpty()
            val chain = initialChain ?: state.selectedChain
            val candidateKeyId = keyId ?: state.transferAccountKeyId
            val resolvedKeyId = candidateKeyId?.takeIf { id -> accounts.any { it.keyId == id } }
                ?: accounts.firstOrNull()?.keyId
            state.copy(
                transferAccountKeyId = resolvedKeyId,
                transferChain = chain,
                transferError = null,
            )
        }
        ensureTransferAccountOverviewLoaded(force = false)
    }

    // =====================================================================
    // Watch-Only RPC queries
    // =====================================================================

    fun refreshAllBalancesForSelectedChain() {
        val accounts = _uiState.value.wallet?.accounts.orEmpty()
        if (accounts.isEmpty()) return
        val chain = _uiState.value.selectedChain
        watchOnlyRefreshJob?.cancel()
        watchOnlyRefreshJob = viewModelScope.launch {
            for (acc in accounts) {
                fetchOverviewInternal(chain, acc.addressFor(chain))
            }
        }
    }

    fun refreshAccountDetail(keyId: Int, chain: WalletChain) {
        val acc = _uiState.value.wallet?.accounts?.firstOrNull { it.keyId == keyId } ?: return
        val addr = acc.addressFor(chain)
        watchOnlyRefreshJob?.cancel()
        watchOnlyRefreshJob = viewModelScope.launch {
            fetchOverviewInternal(chain, addr)
            fetchHistoryInternal(chain, addr)
        }
    }

    private suspend fun fetchOverviewInternal(chain: WalletChain, address: String) {
        val key = cacheKey(chain, address)
        _uiState.update { it.copy(overviews = it.overviews + (key to AsyncLoadState.Loading)) }
        try {
            val summary = when (chain) {
                WalletChain.ETH, WalletChain.BSC -> {
                    val ov = gateway.fetchEvmOverview(chain, address)
                    ChainBalanceSummary(
                        nativeRaw = ov.nativeWei,
                        usdtRaw = ov.usdtRaw,
                        nativeDecimals = chain.nativeDecimals,
                        usdtDecimals = chain.usdtDecimals,
                        nativeSymbol = chain.nativeSymbol,
                        evmOverview = ov,
                    )
                }
                WalletChain.TRON -> {
                    val ov = gateway.fetchTronOverview(address)
                    ChainBalanceSummary(
                        nativeRaw = BigInteger.valueOf(ov.nativeSun),
                        usdtRaw = ov.usdtRaw,
                        nativeDecimals = chain.nativeDecimals,
                        usdtDecimals = chain.usdtDecimals,
                        nativeSymbol = chain.nativeSymbol,
                        tronOverview = ov,
                    )
                }
            }
            _uiState.update {
                it.copy(overviews = it.overviews + (key to AsyncLoadState.Success(summary)))
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val isPerm = e is ChainRpcException.NetworkPermissionDeniedException
            _uiState.update {
                it.copy(
                    overviews = it.overviews + (
                        key to AsyncLoadState.Error(
                            message = formatRpcError(e),
                            isPermissionDenied = isPerm,
                        )
                        ),
                )
            }
        }
    }

    private suspend fun fetchHistoryInternal(chain: WalletChain, address: String) {
        val key = cacheKey(chain, address)
        _uiState.update { it.copy(txHistories = it.txHistories + (key to AsyncLoadState.Loading)) }
        try {
            val res = when (chain) {
                WalletChain.ETH -> gateway.fetchEthTransactions(address)
                WalletChain.BSC -> gateway.fetchBscTransactions(address)
                WalletChain.TRON -> gateway.fetchTronTransactions(address)
            }
            _uiState.update {
                it.copy(
                    txHistories = it.txHistories + (
                        key to AsyncLoadState.Success(res.items, partial = res.partial)
                        ),
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val isPerm = e is ChainRpcException.NetworkPermissionDeniedException
            _uiState.update {
                it.copy(
                    txHistories = it.txHistories + (
                        key to AsyncLoadState.Error(
                            message = formatRpcError(e),
                            isPermissionDenied = isPerm,
                        )
                        ),
                )
            }
        }
    }

    // =====================================================================
    // Import Account
    // =====================================================================

    fun updateImportKeyId(value: String) {
        _uiState.update { it.copy(importKeyIdText = value, importError = null) }
    }

    fun updateImportLabel(value: String) {
        _uiState.update { it.copy(importLabel = value, importError = null) }
    }

    fun updateImportPin(value: String) {
        _uiState.update { it.copy(importPin = value, importError = null) }
    }

    fun updateImportNickname(value: String) {
        _uiState.update { it.copy(importNickname = value, importError = null) }
    }

    fun updateImportFinalTryAck(checked: Boolean) {
        _uiState.update { it.copy(importFinalTryAck = checked) }
    }

    fun dismissImportFinalTryDialog() {
        _uiState.update {
            it.copy(
                importFinalTryRequired = false,
                importFinalTryAck = false,
                importPin = "",
                importLabel = "",
            )
        }
    }

    fun resetImportForm() {
        _uiState.update {
            it.copy(
                importKeyIdText = "",
                importLabel = "",
                importPin = "",
                importNickname = "",
                importError = null,
                importFinalTryRequired = false,
                importFinalTryAck = false,
            )
        }
    }

    fun submitImport(allowFinalTry: Boolean = false, onSuccess: () -> Unit = {}) {
        val snapshot = _uiState.value
        if (snapshot.importBusy) return

        val parsedKeyId = try {
            gateway.parseKeyIdInput(snapshot.importKeyIdText)
        } catch (e: Exception) {
            _uiState.update { it.copy(importError = e.message ?: "CKA_ID 格式无效") }
            return
        }

        if (snapshot.importLabel.trim().isEmpty()) {
            _uiState.update { it.copy(importError = "请输入 CKA_LABEL 密钥标签") }
            return
        }
        if (snapshot.importPin.isEmpty()) {
            _uiState.update { it.copy(importError = "请输入 User PIN") }
            return
        }
        if (allowFinalTry && !snapshot.importFinalTryAck) {
            _uiState.update { it.copy(importError = "请先勾选确认最后一次 PIN 尝试风险") }
            return
        }

        val labelBytes = snapshot.importLabel.toByteArray(Charsets.UTF_8)
        val pinBytes = snapshot.importPin.toByteArray(Charsets.UTF_8)
        val nickname = snapshot.importNickname.trim().ifEmpty { null }
        val previousDeviceId = snapshot.wallet?.deviceId

        // Immediately clear UI credential strings before starting hardware call
        _uiState.update {
            it.copy(
                importLabel = "",
                importPin = "",
                importBusy = true,
                importError = null,
                importFinalTryRequired = false,
                importFinalTryAck = false,
            )
        }

        viewModelScope.launch {
            try {
                val updated = gateway.importAccount(
                    keyId = parsedKeyId,
                    labelBytes = labelBytes,
                    pinBytes = pinBytes,
                    nickname = nickname,
                    allowFinalTry = allowFinalTry,
                )
                val deviceSwitchedNotice = if (
                    previousDeviceId != null &&
                    updated.deviceId != null &&
                    updated.deviceId != previousDeviceId
                ) {
                    "活跃硬件设备已切换为 ${updated.deviceName ?: updated.deviceId}。历史设备缓存已保留；若新卡为 DKEK 备份恢复的同密钥备卡，签名时无需重新导入。"
                } else {
                    null
                }
                _uiState.update {
                    it.copy(
                        wallet = updated,
                        importBusy = false,
                        importKeyIdText = "",
                        importNickname = "",
                        quarantinedCorruptFileBanner = updated.quarantinedCorruptFile,
                        deviceSwitchNotice = deviceSwitchedNotice ?: it.deviceSwitchNotice,
                        importSuccessNotice = "导入完成（CKA_ID $parsedKeyId），硬件会话已关闭，可以拔出 Nitrokey HSM 2。",
                    )
                }
                refreshAllBalancesForSelectedChain()
                onSuccess()
            } catch (e: WalletActionException.FinalTryConfirmationRequired) {
                // Zeroed in gateway finally; clear UI buffers & require user checkbox + PIN re-entry
                _uiState.update {
                    it.copy(
                        importBusy = false,
                        importLabel = "",
                        importPin = "",
                        importFinalTryRequired = true,
                        importFinalTryAck = false,
                        importError = e.message,
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        importBusy = false,
                        importError = e.message ?: "导入账户失败",
                    )
                }
            } finally {
                pinBytes.fill(0)
                labelBytes.fill(0)
            }
        }
    }

    fun cancelActiveUsbOperation() {
        gateway.cancelActiveUsbOperation()
    }

    // =====================================================================
    // Account Detail: Rename / Remove local cache
    // =====================================================================

    fun renameAccount(keyId: Int, nickname: String, onDone: () -> Unit = {}) {
        _uiState.update { it.copy(accountEditBusy = true, accountEditError = null) }
        try {
            val updatedAccount = gateway.renameAccount(keyId, nickname)
            _uiState.update { state ->
                val cur = state.wallet
                val updatedList = cur?.accounts?.map {
                    if (it.keyId == keyId) updatedAccount else it
                }.orEmpty()
                state.copy(
                    wallet = cur?.copy(accounts = updatedList),
                    accountEditBusy = false,
                )
            }
            onDone()
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    accountEditBusy = false,
                    accountEditError = e.message ?: "修改备注失败",
                )
            }
        }
    }

    fun removeLocalCachedAccount(keyId: Int, onDone: () -> Unit = {}) {
        _uiState.update { it.copy(accountEditBusy = true, accountEditError = null) }
        try {
            val updated = gateway.removeAccount(keyId)
            _uiState.update { state ->
                val nextTransferKeyId = if (state.transferAccountKeyId == keyId) {
                    updated.accounts.firstOrNull()?.keyId
                } else {
                    state.transferAccountKeyId
                }
                state.copy(
                    wallet = updated,
                    accountEditBusy = false,
                    transferAccountKeyId = nextTransferKeyId,
                    preparedTransfer = if (state.transferAccountKeyId == keyId) null else state.preparedTransfer,
                )
            }
            onDone()
        } catch (e: Exception) {
            _uiState.update {
                it.copy(
                    accountEditBusy = false,
                    accountEditError = e.message ?: "移除本地缓存失败",
                )
            }
        }
    }

    // =====================================================================
    // Transfer & Sign Auth & Manual Broadcast
    // =====================================================================

    fun updateTransferChain(chain: WalletChain) {
        _uiState.update {
            it.copy(
                transferChain = chain,
                transferError = null,
                preparedTransfer = null,
            )
        }
        ensureTransferAccountOverviewLoaded(force = false)
    }

    fun updateTransferAsset(asset: WalletAsset) {
        _uiState.update {
            it.copy(
                transferAsset = asset,
                transferError = null,
                preparedTransfer = null,
            )
        }
    }

    fun updateTransferAccount(keyId: Int) {
        _uiState.update {
            it.copy(
                transferAccountKeyId = keyId,
                transferError = null,
                preparedTransfer = null,
            )
        }
        ensureTransferAccountOverviewLoaded(force = false)
    }

    fun refreshTransferAccountBalance() {
        ensureTransferAccountOverviewLoaded(force = true)
    }

    private fun ensureTransferAccountOverviewLoaded(force: Boolean) {
        val state = _uiState.value
        val acc = state.wallet?.accounts?.firstOrNull { it.keyId == state.transferAccountKeyId } ?: return
        val chain = state.transferChain
        val address = acc.addressFor(chain)
        val key = cacheKey(chain, address)
        watchOnlyRefreshJob?.cancel()
        watchOnlyRefreshJob = null
        if (!force && state.overviews[key] is AsyncLoadState.Success) {
            return
        }
        watchOnlyRefreshJob = viewModelScope.launch {
            fetchOverviewInternal(chain, address)
        }
    }

    fun updateTransferTo(to: String) {
        _uiState.update { it.copy(transferTo = to, transferError = null) }
    }

    fun updateTransferAmount(amount: String) {
        _uiState.update { it.copy(transferAmount = amount, transferError = null) }
    }

    fun prepareTransfer(onPrepared: () -> Unit = {}) {
        val state = _uiState.value
        if (state.prepareBusy) return

        val acc = state.wallet?.accounts?.firstOrNull { it.keyId == state.transferAccountKeyId }
        if (acc == null) {
            _uiState.update { it.copy(transferError = "请先导入或选择一个账户") }
            return
        }

        val chain = state.transferChain
        val asset = state.transferAsset
        val from = acc.addressFor(chain)
        val rawTo = state.transferTo.trim()
        val rawAmount = state.transferAmount.trim()

        if (rawTo.isEmpty()) {
            _uiState.update { it.copy(transferError = "请输入收款地址") }
            return
        }
        if (rawAmount.isEmpty()) {
            _uiState.update { it.copy(transferError = "请输入转账金额") }
            return
        }

        val normalizedTo = try {
            gateway.validateAddressInput(chain, rawTo)
        } catch (e: Exception) {
            _uiState.update { it.copy(transferError = e.message ?: "收款地址无效") }
            return
        }

        if (normalizedTo.equals(from, ignoreCase = chain.isEvm)) {
            _uiState.update { it.copy(transferError = "收款地址不能是自己") }
            return
        }

        val decimals = if (asset == WalletAsset.USDT) chain.usdtDecimals else chain.nativeDecimals
        val amountRaw = try {
            BigInteger(gateway.parseAndValidateAmountInput(rawAmount, decimals))
        } catch (e: Exception) {
            _uiState.update { it.copy(transferError = e.message ?: "金额格式无效") }
            return
        }

        _uiState.update { it.copy(prepareBusy = true, transferError = null) }

        viewModelScope.launch {
            try {
                val prepared = if (chain.isEvm) {
                    val ov = gateway.fetchEvmOverview(chain, from)
                    val summary = ChainBalanceSummary(
                        nativeRaw = ov.nativeWei,
                        usdtRaw = ov.usdtRaw,
                        nativeDecimals = chain.nativeDecimals,
                        usdtDecimals = chain.usdtDecimals,
                        nativeSymbol = chain.nativeSymbol,
                        evmOverview = ov,
                    )
                    _uiState.update {
                        it.copy(overviews = it.overviews + (cacheKey(chain, from) to AsyncLoadState.Success(summary)))
                    }
                    if (asset == WalletAsset.USDT && amountRaw > ov.usdtRaw) {
                        throw IllegalArgumentException(
                            "USDT 余额不足（可用 ${formatUnits(ov.usdtRaw, chain.usdtDecimals)}）",
                        )
                    }
                    if (asset == WalletAsset.NATIVE && amountRaw >= ov.nativeWei) {
                        throw IllegalArgumentException(
                            "${chain.nativeSymbol} 余额不足（可用 ${formatUnits(ov.nativeWei, chain.nativeDecimals)}）",
                        )
                    }

                    val evmParams = gateway.prepareEvmTxParams(chain, from, normalizedTo, asset, amountRaw)
                    if (evmParams.gasPriceWei > BigInteger.valueOf(ChainConstants.ETH_MAX_GAS_PRICE_WEI)) {
                        throw IllegalArgumentException("当前 Gas 价格异常偏高 (>500 Gwei)，请稍后再试")
                    }
                    val feeWei = evmParams.gasPriceWei * BigInteger.valueOf(evmParams.gasLimit)
                    val insufficientFee = if (asset == WalletAsset.USDT) {
                        feeWei > ov.nativeWei
                    } else {
                        amountRaw + feeWei > ov.nativeWei
                    }
                    if (insufficientFee) {
                        throw IllegalArgumentException(
                            "${chain.nativeSymbol} 不足以支付手续费（预计 ${formatUnits(feeWei, 18, 6)} ${chain.nativeSymbol}）",
                        )
                    }

                    PreparedTransfer(
                        keyId = acc.keyId,
                        chain = chain,
                        asset = asset,
                        from = from,
                        to = normalizedTo,
                        amount = rawAmount,
                        feeSummaryText = "≈ ${formatUnits(feeWei, 18, 6)} ${chain.nativeSymbol}（Gas ${evmParams.gasLimit} × ${formatUnits(evmParams.gasPriceWei, 9, 2)} Gwei，上限）",
                        evmPrepared = evmParams,
                    )
                } else {
                    val inputs = gateway.fetchTronPreparedInputs(from, normalizedTo, asset, amountRaw)
                    val summary = ChainBalanceSummary(
                        nativeRaw = BigInteger.valueOf(inputs.overview.nativeSun),
                        usdtRaw = inputs.overview.usdtRaw,
                        nativeDecimals = chain.nativeDecimals,
                        usdtDecimals = chain.usdtDecimals,
                        nativeSymbol = chain.nativeSymbol,
                        tronOverview = inputs.overview,
                    )
                    _uiState.update {
                        it.copy(overviews = it.overviews + (cacheKey(chain, from) to AsyncLoadState.Success(summary)))
                    }
                    if (!inputs.overview.activated) {
                        throw IllegalArgumentException("当前 TRON 地址尚未激活，请先转入少量 TRX")
                    }
                    if (asset == WalletAsset.USDT && amountRaw > inputs.overview.usdtRaw) {
                        throw IllegalArgumentException(
                            "USDT 余额不足（可用 ${formatUnits(inputs.overview.usdtRaw, 6)}）",
                        )
                    }

                    val est = gateway.estimateTronFeeUi(
                        simEnergyUsed = inputs.simEnergyUsed,
                        accountEnergyRemaining = inputs.overview.energyAvail,
                        energyFeeSun = inputs.params.energyFeeSun,
                        netFeeSun = inputs.params.netFeeSun,
                        freeNetRemaining = inputs.overview.freeNetAvail,
                        stakedNetRemaining = inputs.overview.stakedNetAvail,
                        trxBalanceSun = inputs.overview.nativeSun,
                        transferAmountSun = amountRaw.min(BigInteger.valueOf(Long.MAX_VALUE)).toLong(),
                        toActivated = inputs.toActivated,
                        isUsdt = asset == WalletAsset.USDT,
                    )

                    if (est.exceedsFeeLimitBlock) {
                        throw IllegalArgumentException(
                            "预计能量燃烧 ${formatUnits(BigInteger.valueOf(est.energyBurnSun), 6, 2)} TRX，超过 50 TRX 安全上限，请先质押或租赁能量",
                        )
                    }
                    if (est.insufficientTrxForFee) {
                        throw IllegalArgumentException(
                            "TRX 不足以支付手续费（预计燃烧 ${formatUnits(BigInteger.valueOf(est.totalFeeSun), 6, 2)} TRX，可用 ${formatUnits(BigInteger.valueOf(inputs.overview.nativeSun), 6, 2)} TRX）",
                        )
                    }

                    val warning = buildString {
                        if (asset == WalletAsset.USDT) {
                            append("预计消耗能量 ${inputs.simEnergyUsed}（可用 ${inputs.overview.energyAvail}）")
                            if (!inputs.toActivated) {
                                append("；收款方未激活或从未持有 USDT，能量消耗可能翻倍")
                            }
                        } else if (!inputs.toActivated) {
                            append("收款地址尚未激活，本次转账会激活该地址并额外燃烧 1 TRX")
                        }
                    }.ifEmpty { null }

                    val feeText = if (est.totalFeeSun == 0L) {
                        "0 TRX（使用账户带宽 / 能量）"
                    } else {
                        "≈ ${formatUnits(BigInteger.valueOf(est.totalFeeSun), 6, 2)} TRX（预计燃烧）"
                    }

                    PreparedTransfer(
                        keyId = acc.keyId,
                        chain = chain,
                        asset = asset,
                        from = from,
                        to = normalizedTo,
                        amount = rawAmount,
                        feeSummaryText = feeText,
                        warningText = warning,
                        tronEstimate = est,
                    )
                }

                _uiState.update {
                    it.copy(
                        prepareBusy = false,
                        preparedTransfer = prepared,
                        signLabel = "",
                        signPin = "",
                        signError = null,
                        signFinalTryRequired = false,
                        signFinalTryAck = false,
                    )
                }
                onPrepared()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        prepareBusy = false,
                        transferError = formatRpcError(e),
                    )
                }
            }
        }
    }

    fun updateSignLabel(value: String) {
        _uiState.update { it.copy(signLabel = value, signError = null) }
    }

    fun updateSignPin(value: String) {
        _uiState.update { it.copy(signPin = value, signError = null) }
    }

    fun updateSignFinalTryAck(checked: Boolean) {
        _uiState.update { it.copy(signFinalTryAck = checked) }
    }

    fun dismissSignFinalTryDialog() {
        _uiState.update {
            it.copy(
                signFinalTryRequired = false,
                signFinalTryAck = false,
                signPin = "",
                signLabel = "",
            )
        }
    }

    fun submitSign(allowFinalTry: Boolean = false, onSigned: () -> Unit = {}) {
        val state = _uiState.value
        val prepared = state.preparedTransfer ?: return
        if (state.signBusy) return

        if (state.signLabel.trim().isEmpty()) {
            _uiState.update { it.copy(signError = "请输入 CKA_LABEL 密钥标签") }
            return
        }
        if (state.signPin.isEmpty()) {
            _uiState.update { it.copy(signError = "请输入 User PIN") }
            return
        }
        if (allowFinalTry && !state.signFinalTryAck) {
            _uiState.update { it.copy(signError = "请先勾选确认最后一次 PIN 尝试风险") }
            return
        }

        val labelBytes = state.signLabel.toByteArray(Charsets.UTF_8)
        val pinBytes = state.signPin.toByteArray(Charsets.UTF_8)

        // Immediately clear UI credential strings before starting hardware call
        _uiState.update {
            it.copy(
                signLabel = "",
                signPin = "",
                signBusy = true,
                signError = null,
                signFinalTryRequired = false,
                signFinalTryAck = false,
            )
        }

        viewModelScope.launch {
            try {
                val tronRefBlock = if (prepared.chain == WalletChain.TRON) {
                    gateway.fetchTronNowBlock()
                } else {
                    null
                }

                val signed = gateway.signTransaction(
                    keyId = prepared.keyId,
                    chain = prepared.chain,
                    asset = prepared.asset,
                    to = prepared.to,
                    amount = prepared.amount,
                    evmPrepared = prepared.evmPrepared,
                    tronRefBlock = tronRefBlock,
                    labelBytes = labelBytes,
                    pinBytes = pinBytes,
                    allowFinalTry = allowFinalTry,
                )

                savedStateHandle[KEY_PENDING_SIGNED_TX] = signed
                _uiState.update {
                    it.copy(
                        signBusy = false,
                        preparedTransfer = null,
                        broadcastStatus = BroadcastStatus.Idle,
                        txChainStatusMessage = null,
                    )
                }
                onSigned()
            } catch (e: WalletActionException.FinalTryConfirmationRequired) {
                _uiState.update {
                    it.copy(
                        signBusy = false,
                        signLabel = "",
                        signPin = "",
                        signFinalTryRequired = true,
                        signFinalTryAck = false,
                        signError = e.message,
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        signBusy = false,
                        signError = formatRpcError(e),
                    )
                }
            } finally {
                pinBytes.fill(0)
                labelBytes.fill(0)
            }
        }
    }

    fun broadcastPendingTx() {
        val pending = pendingSignedTx.value ?: return
        val cur = _uiState.value.broadcastStatus
        if (cur is BroadcastStatus.Broadcasting || cur is BroadcastStatus.Success) return

        _uiState.update {
            it.copy(
                broadcastStatus = BroadcastStatus.Broadcasting,
                txChainStatusMessage = null,
            )
        }

        viewModelScope.launch {
            try {
                val txId = gateway.broadcastSignedTx(pending)
                _uiState.update {
                    it.copy(broadcastStatus = BroadcastStatus.Success(txId))
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: ChainRpcException.TimeoutException) {
                _uiState.update {
                    it.copy(
                        broadcastStatus = BroadcastStatus.Timeout(
                            "广播请求超时，交易可能已进入节点内存池。请勿重复签名，点击「查询链上状态」核对结果。",
                        ),
                    )
                }
            } catch (e: Exception) {
                val isPerm = e is ChainRpcException.NetworkPermissionDeniedException
                _uiState.update {
                    it.copy(
                        broadcastStatus = BroadcastStatus.Error(
                            message = formatRpcError(e),
                            isPermissionDenied = isPerm,
                        ),
                    )
                }
            }
        }
    }

    fun queryPendingTxStatus() {
        val pending = pendingSignedTx.value ?: return
        if (_uiState.value.txStatusCheckBusy) return

        _uiState.update { it.copy(txStatusCheckBusy = true, txChainStatusMessage = null) }
        viewModelScope.launch {
            try {
                val status = gateway.queryTxStatus(pending.chain, pending.txId)
                val msg = when (status) {
                    is TxChainStatus.ConfirmedSuccess ->
                        "链上已确认成功" + (status.blockNumber?.let { "（区块 #$it）" } ?: "")
                    is TxChainStatus.ConfirmedFailed ->
                        "链上执行失败" + (status.reason?.let { "：$it" } ?: "")
                    TxChainStatus.PendingInMempool ->
                        "交易已在节点内存池中等待出块确认"
                    TxChainStatus.NotFound ->
                        "节点暂未检索到该交易（可能仍在传播或未上链）"
                }
                _uiState.update {
                    it.copy(
                        txStatusCheckBusy = false,
                        txChainStatusMessage = msg,
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        txStatusCheckBusy = false,
                        txChainStatusMessage = "查链失败：${formatRpcError(e)}",
                    )
                }
            }
        }
    }

    fun clearPendingSignedTx() {
        savedStateHandle[KEY_PENDING_SIGNED_TX] = null
        _uiState.update {
            it.copy(
                broadcastStatus = BroadcastStatus.Idle,
                txChainStatusMessage = null,
            )
        }
    }

    // =====================================================================
    // Settings & Stateless HSM Diagnostics
    // =====================================================================

    fun saveNetworkSettings(
        ethUrl: String,
        bscUrl: String,
        tronUrl: String,
        tronApiKey: String,
    ) {
        if (_uiState.value.settingsSaving) return
        _uiState.update { it.copy(settingsSaving = true, settingsError = null, settingsMessage = null) }

        viewModelScope.launch {
            try {
                val cleanEth = NetworkConfigStore.validateHttpsUrl(ethUrl)
                val cleanBsc = NetworkConfigStore.validateHttpsUrl(bscUrl)
                val cleanTron = NetworkConfigStore.validateHttpsUrl(tronUrl)
                val cleanKey = tronApiKey.trim().ifEmpty { null }

                // Verify EVM chain IDs (0x1 / 0x38) before persisting
                gateway.verifyEvmChainId(WalletChain.ETH, cleanEth)
                gateway.verifyEvmChainId(WalletChain.BSC, cleanBsc)

                val saved = gateway.saveNetworkConfig(
                    NetworkConfig(
                        ethRpcUrl = cleanEth,
                        bscRpcUrl = cleanBsc,
                        tronRpcUrl = cleanTron,
                        tronGridApiKey = cleanKey,
                    ),
                )
                _uiState.update {
                    it.copy(
                        networkConfig = saved,
                        settingsSaving = false,
                        settingsMessage = "HTTPS 节点配置校验通过并已保存",
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        settingsSaving = false,
                        settingsError = formatRpcError(e),
                    )
                }
            }
        }
    }

    fun restoreDefaultNetworkSettings() {
        val defaults = gateway.restoreDefaultNetworkConfig()
        _uiState.update {
            it.copy(
                networkConfig = defaults,
                settingsError = null,
                settingsMessage = "已恢复默认公共节点配置",
            )
        }
    }

    fun clearSettingsMessages() {
        _uiState.update { it.copy(settingsMessage = null, settingsError = null) }
    }

    fun testHsmConnection() {
        if (_uiState.value.diagnosticsBusy) return
        _uiState.update {
            it.copy(
                diagnosticsBusy = true,
                diagnosticsResult = null,
                diagnosticsError = null,
            )
        }
        viewModelScope.launch {
            try {
                val diag = gateway.probeHsmDiagnostics()
                _uiState.update {
                    it.copy(
                        diagnosticsBusy = false,
                        diagnosticsResult = diag,
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        diagnosticsBusy = false,
                        diagnosticsError = e.message ?: "硬件连接测试失败",
                    )
                }
            }
        }
    }

    fun dismissDiagnosticsDialog() {
        _uiState.update {
            it.copy(
                diagnosticsResult = null,
                diagnosticsError = null,
            )
        }
    }

    // =====================================================================
    // GitHub Releases In-App Updater
    // =====================================================================

    fun checkForAppUpdate(
        currentVersionName: String = BuildConfig.VERSION_NAME,
        isDebugBuild: Boolean = BuildConfig.DEBUG,
    ) {
        val current = _uiState.value.appUpdateState
        if (current is AppUpdateState.Checking || current is AppUpdateState.Downloading) return

        appUpdateJob?.cancel()
        _uiState.update { it.copy(appUpdateState = AppUpdateState.Checking) }
        appUpdateJob = viewModelScope.launch {
            try {
                when (val result = gateway.checkLatestAppRelease(currentVersionName, isDebugBuild)) {
                    is AppUpdateCheckResult.UpToDate -> {
                        _uiState.update {
                            it.copy(
                                appUpdateState = AppUpdateState.UpToDate(
                                    latestTag = result.latestTag,
                                    releaseUrl = result.releaseUrl,
                                ),
                            )
                        }
                    }
                    is AppUpdateCheckResult.UpdateAvailable -> {
                        _uiState.update {
                            it.copy(appUpdateState = AppUpdateState.Available(result.release))
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        appUpdateState = AppUpdateState.Error(
                            message = formatUpdateError(e),
                            releaseUrl = AppUpdateClient.RELEASES_PAGE_URL,
                        ),
                    )
                }
            }
        }
    }

    fun downloadAndVerifyAppUpdate() {
        val cur = _uiState.value.appUpdateState
        val release = (cur as? AppUpdateState.Available)?.release ?: return

        appUpdateJob?.cancel()
        val initialTotal = release.apkAsset?.sizeBytes ?: -1L
        _uiState.update {
            it.copy(appUpdateState = AppUpdateState.Downloading(release, 0L, initialTotal))
        }
        appUpdateJob = viewModelScope.launch {
            var lastEmitMs = 0L
            try {
                val verified = gateway.downloadAndVerifyAppUpdate(release) { downloaded, total ->
                    val now = System.currentTimeMillis()
                    if (now - lastEmitMs >= 100L || (total > 0L && downloaded >= total)) {
                        lastEmitMs = now
                        _uiState.update {
                            it.copy(
                                appUpdateState = AppUpdateState.Downloading(
                                    release = release,
                                    downloadedBytes = downloaded,
                                    totalBytes = total,
                                ),
                            )
                        }
                    }
                }
                _uiState.update {
                    it.copy(
                        appUpdateState = AppUpdateState.ReadyToInstall(
                            release = release,
                            apkFilePath = verified.file.absolutePath,
                            sha256Hex = verified.sha256Hex,
                        ),
                    )
                }
            } catch (e: CancellationException) {
                _uiState.update {
                    if (it.appUpdateState is AppUpdateState.Downloading) {
                        it.copy(appUpdateState = AppUpdateState.Available(release))
                    } else {
                        it
                    }
                }
                throw e
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        appUpdateState = AppUpdateState.Error(
                            message = formatUpdateError(e),
                            releaseUrl = release.htmlUrl,
                        ),
                    )
                }
            }
        }
    }

    fun cancelAppUpdateDownload() {
        val cur = _uiState.value.appUpdateState
        if (cur is AppUpdateState.Downloading) {
            appUpdateJob?.cancel()
            appUpdateJob = null
            _uiState.update { it.copy(appUpdateState = AppUpdateState.Available(cur.release)) }
        }
    }

    override fun onCleared() {
        super.onCleared()
        clearUncommittedCredentialsOnStop()
        gateway.close()
    }

    companion object {
        const val KEY_PENDING_SIGNED_TX = "pending_signed_tx"

        fun cacheKey(chain: WalletChain, address: String): String =
            "${chain.name}:$address"

        fun formatRpcError(e: Throwable): String = when (e) {
            is ChainRpcException.NetworkPermissionDeniedException ->
                "系统网络权限（Network）已关闭，请在 GrapheneOS 应用权限中开启 Network 后重试"
            is ChainRpcException.RateLimitedException ->
                "上游节点限流（HTTP 429），请在设置中配置自定义 HTTPS RPC 或 TronGrid API Key"
            is ChainRpcException.HttpStatusException ->
                "上游节点异常（HTTP ${e.statusCode}）：${e.message}"
            else -> e.message ?: "操作失败"
        }

        fun formatUpdateError(e: Throwable): String = when (e) {
            is AppUpdateException.NetworkPermissionDeniedException ->
                "系统网络权限（Network）已关闭，请在 GrapheneOS 应用权限中开启 Network 后重试"
            else -> e.message ?: "更新检查或下载失败"
        }

        fun formatUnits(raw: BigInteger, decimals: Int, maxFractionDigits: Int = 6): String {
            if (decimals <= 0) return raw.toString()
            val bd = BigDecimal(raw).movePointLeft(decimals)
            val scaled = bd.setScale(maxFractionDigits.coerceAtMost(decimals), RoundingMode.DOWN)
                .stripTrailingZeros()
            return if (scaled.scale() <= 0) scaled.toPlainString() else scaled.toPlainString()
        }

        fun factory(appContext: Context): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(
                    modelClass: Class<T>,
                    extras: CreationExtras,
                ): T {
                    val savedStateHandle = extras.createSavedStateHandle()
                    val repo = WalletRepository(appContext.applicationContext)
                    return WalletViewModel(savedStateHandle, repo) as T
                }
            }
    }
}
