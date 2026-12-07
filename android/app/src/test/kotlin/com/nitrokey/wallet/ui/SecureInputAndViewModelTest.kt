package com.nitrokey.wallet.ui

import android.os.Parcelable
import androidx.lifecycle.SavedStateHandle
import com.nitrokey.wallet.data.AppUpdateAsset
import com.nitrokey.wallet.data.AppUpdateCheckResult
import com.nitrokey.wallet.data.AppUpdateClient
import com.nitrokey.wallet.data.AppUpdateRelease
import com.nitrokey.wallet.data.EvmOverview
import com.nitrokey.wallet.data.EvmPreparedTx
import com.nitrokey.wallet.data.HsmConnectionDiagnostics
import com.nitrokey.wallet.data.NetworkConfig
import com.nitrokey.wallet.data.PendingSignedTx
import com.nitrokey.wallet.data.TronFeeEstimateUi
import com.nitrokey.wallet.data.TronOverview
import com.nitrokey.wallet.data.TronPreparedInputs
import com.nitrokey.wallet.data.TronReferenceBlock
import com.nitrokey.wallet.data.TxChainStatus
import com.nitrokey.wallet.data.TxHistoryResult
import com.nitrokey.wallet.data.VerifiedUpdateApk
import com.nitrokey.wallet.data.WalletAccount
import com.nitrokey.wallet.data.WalletActionException
import com.nitrokey.wallet.data.WalletAsset
import com.nitrokey.wallet.data.WalletChain
import com.nitrokey.wallet.data.WalletGateway
import com.nitrokey.wallet.data.WalletSnapshot
import com.nitrokey.wallet.ui.components.SecureInputHelpers
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.math.BigInteger

@OptIn(ExperimentalCoroutinesApi::class)
class SecureInputAndViewModelTest {

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `extractUtf8AndZeroSource encodes UTF-8 and wipes source CharArray`() {
        val chars = charArrayOf('1', '2', '3', '4', '5', '6')
        val bytes = SecureInputHelpers.extractUtf8AndZeroSource(chars)
        assertArrayEquals("123456".toByteArray(Charsets.UTF_8), bytes)
        assertTrue(chars.all { it == '\u0000' })
    }

    @Test
    fun `formatKeyIdPreview parses decimal and 0x hex in 0-254 range`() {
        assertEquals("= 20 (0x14)", SecureInputHelpers.formatKeyIdPreview("20").getOrThrow())
        assertEquals("= 20 (0x14)", SecureInputHelpers.formatKeyIdPreview("0x14").getOrThrow())
        assertEquals("= 0 (0x00)", SecureInputHelpers.formatKeyIdPreview("0").getOrThrow())
        assertEquals("= 254 (0xFE)", SecureInputHelpers.formatKeyIdPreview("0xfe").getOrThrow())
        assertTrue(SecureInputHelpers.formatKeyIdPreview("255").isFailure)
        assertTrue(SecureInputHelpers.formatKeyIdPreview("0xFF").isFailure)
        assertTrue(SecureInputHelpers.formatKeyIdPreview("abc").isFailure)
    }

    @Test
    fun `import zeroes credential buffers and never auto-retries FinalTryConfirmationRequired`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway().apply {
            importErrorToThrow = WalletActionException.FinalTryConfirmationRequired()
        }
        val vm = WalletViewModel(SavedStateHandle(), gateway)

        vm.updateImportKeyId("20")
        vm.updateImportLabel("eth-key")
        vm.updateImportPin("648219")
        vm.submitImport(allowFinalTry = false)
        advanceUntilIdle()

        // Must invoke gateway exactly once (no auto-retry)
        assertEquals(1, gateway.importCallCount)
        assertFalse(gateway.lastAllowFinalTry)
        // Passed ByteArrays must have been zeroized in finally
        assertTrue(gateway.lastObservedPinBytes!!.all { it == 0.toByte() })
        assertTrue(gateway.lastObservedLabelBytes!!.all { it == 0.toByte() })

        // UI state cleared and red confirmation dialog requested
        val stateAfterFirst = vm.uiState.value
        assertTrue(stateAfterFirst.importFinalTryRequired)
        assertFalse(stateAfterFirst.importFinalTryAck)
        assertEquals("", stateAfterFirst.importPin)
        assertEquals("", stateAfterFirst.importLabel)

        // Now user acknowledges, re-enters credentials, and manually submits with allowFinalTry=true
        gateway.importErrorToThrow = null
        vm.updateImportFinalTryAck(true)
        vm.updateImportLabel("eth-key")
        vm.updateImportPin("648219")
        vm.submitImport(allowFinalTry = true)
        advanceUntilIdle()

        assertEquals(2, gateway.importCallCount)
        assertTrue(gateway.lastAllowFinalTry)
        assertFalse(vm.uiState.value.importFinalTryRequired)
        assertTrue(gateway.lastObservedPinBytes!!.all { it == 0.toByte() })
        assertTrue(gateway.lastObservedLabelBytes!!.all { it == 0.toByte() })
    }

    @Test
    fun `sign zeroes buffers, persists PendingSignedTx in SavedStateHandle across recreation`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway()
        val savedState = SavedStateHandle()
        val vm = WalletViewModel(savedState, gateway)

        vm.onEnterTransferScreen(keyId = 20, initialChain = WalletChain.TRON)
        vm.updateTransferAsset(WalletAsset.USDT)
        vm.updateTransferTo("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        vm.updateTransferAmount("15.5")
        vm.prepareTransfer()
        advanceUntilIdle()

        assertNotNull(vm.uiState.value.preparedTransfer)

        vm.updateSignLabel("tron-key")
        vm.updateSignPin("123456")
        vm.submitSign(allowFinalTry = false)
        advanceUntilIdle()

        // Credential buffers zeroed
        assertTrue(gateway.lastObservedPinBytes!!.all { it == 0.toByte() })
        assertTrue(gateway.lastObservedLabelBytes!!.all { it == 0.toByte() })
        assertEquals("", vm.uiState.value.signPin)
        assertEquals("", vm.uiState.value.signLabel)

        val signed = vm.pendingSignedTx.value
        assertNotNull(signed)
        assertTrue(signed is Parcelable)
        assertEquals(0, signed!!.describeContents())
        assertEquals(1_700_000_600_000L, signed.tronExpirationMs)
        assertEquals(WalletChain.TRON, signed.chain)
        assertEquals("15.5", signed.amount)

        // Simulate process death / ViewModel recreation sharing the same SavedStateHandle
        val recreatedVm = WalletViewModel(savedState, gateway)
        val restored = recreatedVm.pendingSignedTx.value
        assertNotNull(restored)
        assertEquals(signed.txId, restored!!.txId)
        assertEquals(1_700_000_600_000L, restored.tronExpirationMs)
    }

    @Test
    fun `onStop clears uncommitted PIN and CKA_LABEL while retaining recipient and amount`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway()
        val vm = WalletViewModel(SavedStateHandle(), gateway)

        vm.updateImportLabel("import-lbl")
        vm.updateImportPin("654321")
        vm.updateImportFinalTryAck(true)

        vm.updateTransferTo("0x2222222222222222222222222222222222222222")
        vm.updateTransferAmount("1.25")
        vm.updateSignLabel("sign-lbl")
        vm.updateSignPin("999999")
        vm.updateSignFinalTryAck(true)

        vm.clearUncommittedCredentialsOnStop()

        val state = vm.uiState.value
        assertEquals("", state.importLabel)
        assertEquals("", state.importPin)
        assertFalse(state.importFinalTryAck)
        assertEquals("", state.signLabel)
        assertEquals("", state.signPin)
        assertFalse(state.signFinalTryAck)

        // Recipient and amount MUST remain intact
        assertEquals("0x2222222222222222222222222222222222222222", state.transferTo)
        assertEquals("1.25", state.transferAmount)
    }

    @Test
    fun `notifyUsbAttached updates hint without disrupting PendingSignedTx`() = runTest(testDispatcher) {
        val savedState = SavedStateHandle()
        val pending = PendingSignedTx(
            rawTxHex = "deadbeef",
            txId = "0xtxid",
            from = "0x1111111111111111111111111111111111111111",
            chain = WalletChain.ETH,
            asset = WalletAsset.NATIVE,
            to = "0x2222222222222222222222222222222222222222",
            amount = "0.1",
        )
        savedState[WalletViewModel.KEY_PENDING_SIGNED_TX] = pending

        val vm = WalletViewModel(savedState, FakeWalletGateway())
        vm.notifyUsbAttached()

        assertNotNull(vm.uiState.value.usbReadyHint)
        assertEquals(pending, vm.pendingSignedTx.value)
    }

    @Test
    fun `transfer screen auto-loads balance and reuses cached success on switch`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway(includeSecondAccount = true)
        val vm = WalletViewModel(SavedStateHandle(), gateway)

        vm.onEnterTransferScreen(keyId = 20, initialChain = WalletChain.ETH)
        advanceUntilIdle()
        assertEquals(1, gateway.fetchEvmOverviewCount)
        assertTrue(
            vm.uiState.value.overviews[WalletViewModel.cacheKey(WalletChain.ETH, "0x1111111111111111111111111111111111111111")]
                is AsyncLoadState.Success,
        )

        // Switching to second account on ETH loads its balance
        vm.updateTransferAccount(21)
        advanceUntilIdle()
        assertEquals(2, gateway.fetchEvmOverviewCount)
        assertTrue(
            vm.uiState.value.overviews[WalletViewModel.cacheKey(WalletChain.ETH, "0x2222222222222222222222222222222222222222")]
                is AsyncLoadState.Success,
        )

        // Switching back to account 20 reuses the cached Success without extra RPC call
        vm.updateTransferAccount(20)
        advanceUntilIdle()
        assertEquals(2, gateway.fetchEvmOverviewCount)

        // Switching chain to TRON fetches TRON overview
        vm.updateTransferChain(WalletChain.TRON)
        advanceUntilIdle()
        assertEquals(1, gateway.fetchTronOverviewCount)
        assertTrue(
            vm.uiState.value.overviews[WalletViewModel.cacheKey(WalletChain.TRON, "T111111111111111111111111111111111")]
                is AsyncLoadState.Success,
        )
    }

    @Test
    fun `refreshTransferAccountBalance forces fresh RPC even when cached`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway()
        val vm = WalletViewModel(SavedStateHandle(), gateway)

        vm.onEnterTransferScreen(keyId = 20, initialChain = WalletChain.ETH)
        advanceUntilIdle()
        assertEquals(1, gateway.fetchEvmOverviewCount)

        vm.refreshTransferAccountBalance()
        advanceUntilIdle()
        assertEquals(2, gateway.fetchEvmOverviewCount)
    }

    @Test
    fun `removing selected transfer account falls back to remaining account or null`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway(includeSecondAccount = true)
        val vm = WalletViewModel(SavedStateHandle(), gateway)

        vm.onEnterTransferScreen(keyId = 20, initialChain = WalletChain.ETH)
        advanceUntilIdle()
        assertEquals(20, vm.uiState.value.transferAccountKeyId)

        vm.removeLocalCachedAccount(20)
        assertEquals(21, vm.uiState.value.transferAccountKeyId)

        vm.removeLocalCachedAccount(21)
        assertNull(vm.uiState.value.transferAccountKeyId)
    }

    @Test
    fun `checkForAppUpdate and downloadAndVerifyAppUpdate transition to ReadyToInstall`() = runTest(testDispatcher) {
        val gateway = FakeWalletGateway()
        val vm = WalletViewModel(SavedStateHandle(), gateway)

        vm.checkForAppUpdate(currentVersionName = "0.1.3", isDebugBuild = false)
        advanceUntilIdle()
        assertTrue(vm.uiState.value.appUpdateState is AppUpdateState.Available)

        vm.downloadAndVerifyAppUpdate()
        advanceUntilIdle()
        val ready = vm.uiState.value.appUpdateState as AppUpdateState.ReadyToInstall
        assertEquals("android-v0.1.4", ready.release.tagName)
        assertEquals("a".repeat(64), ready.sha256Hex)
        assertEquals("/tmp/nitrokey-update.apk", ready.apkFilePath)
    }

    private class FakeWalletGateway(
        includeSecondAccount: Boolean = false,
    ) : WalletGateway {
        var importCallCount = 0
        var importErrorToThrow: Exception? = null
        var lastAllowFinalTry = false
        var lastObservedPinBytes: ByteArray? = null
        var lastObservedLabelBytes: ByteArray? = null
        var fetchEvmOverviewCount = 0
        var fetchTronOverviewCount = 0

        private val account = WalletAccount(
            keyId = 20,
            accountName = "Main",
            ethAddress = "0x1111111111111111111111111111111111111111",
            tronAddress = "T111111111111111111111111111111111",
        )
        private val secondAccount = WalletAccount(
            keyId = 21,
            accountName = "Backup",
            ethAddress = "0x2222222222222222222222222222222222222222",
            tronAddress = "T222222222222222222222222222222222",
        )
        private val accounts = if (includeSecondAccount) {
            mutableListOf(account, secondAccount)
        } else {
            mutableListOf(account)
        }

        override fun loadWallet(): WalletSnapshot = WalletSnapshot(
            deviceId = "DEV001",
            deviceName = "Nitrokey HSM 2 (DEV001)",
            accounts = accounts.toList(),
            lastSyncTimestamp = 1_700_000_000L,
        )

        override fun renameAccount(keyId: Int, nickname: String): WalletAccount =
            account.copy(accountName = nickname)

        override fun removeAccount(keyId: Int): WalletSnapshot {
            accounts.removeAll { it.keyId == keyId }
            return loadWallet()
        }

        override fun parseKeyIdInput(input: String): Int = input.trim().toInt()

        override fun validateAddressInput(chain: WalletChain, address: String): String = address.trim()

        override fun parseAndValidateAmountInput(amount: String, decimals: Int): String {
            val bd = amount.trim().toBigDecimal()
            return bd.movePointRight(decimals).toBigInteger().toString()
        }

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
        ): TronFeeEstimateUi = TronFeeEstimateUi(
            estimatedBandwidth = 350L,
            bandwidthBurnSun = 0L,
            energyBurnSun = 0L,
            activationFeeSun = 0L,
            totalFeeSun = 0L,
            exceedsFeeLimitBlock = false,
            insufficientTrxForFee = false,
        )

        override suspend fun probeHsmDiagnostics(): HsmConnectionDiagnostics =
            HsmConnectionDiagnostics(0x20A0, 0x4230, "3B...", "APDU", true, 3)

        override suspend fun importAccount(
            keyId: Int,
            labelBytes: ByteArray,
            pinBytes: ByteArray,
            nickname: String?,
            allowFinalTry: Boolean,
        ): WalletSnapshot {
            importCallCount++
            lastAllowFinalTry = allowFinalTry
            lastObservedPinBytes = pinBytes
            lastObservedLabelBytes = labelBytes
            try {
                importErrorToThrow?.let { throw it }
                return loadWallet()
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
            lastAllowFinalTry = allowFinalTry
            lastObservedPinBytes = pinBytes
            lastObservedLabelBytes = labelBytes
            try {
                return PendingSignedTx(
                    rawTxHex = "0a02deadbeef",
                    txId = "tron_tx_01",
                    from = account.addressFor(chain),
                    tronExpirationMs = if (chain == WalletChain.TRON) 1_700_000_600_000L else null,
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

        override fun cancelActiveUsbOperation() {}
        override fun loadNetworkConfig(): NetworkConfig = NetworkConfig()
        override fun saveNetworkConfig(config: NetworkConfig): NetworkConfig = config
        override fun restoreDefaultNetworkConfig(): NetworkConfig = NetworkConfig()
        override suspend fun verifyEvmChainId(chain: WalletChain, rpcUrl: String): Long = 1L
        override suspend fun fetchEvmOverview(chain: WalletChain, address: String): EvmOverview {
            fetchEvmOverviewCount++
            return EvmOverview(BigInteger.TEN.pow(18), BigInteger.TEN.pow(6))
        }

        override suspend fun prepareEvmTxParams(
            chain: WalletChain,
            from: String,
            to: String,
            asset: WalletAsset,
            amountRaw: BigInteger,
        ): EvmPreparedTx = EvmPreparedTx(0L, BigInteger.valueOf(10_000_000_000L), 21_000L)

        override suspend fun fetchEthTransactions(address: String): TxHistoryResult =
            TxHistoryResult(emptyList(), false)

        override suspend fun fetchBscTransactions(address: String): TxHistoryResult =
            TxHistoryResult(emptyList(), false)

        override suspend fun fetchTronOverview(address: String): TronOverview {
            fetchTronOverviewCount++
            return TronOverview(
                activated = true,
                nativeSun = 100_000_000L,
                usdtRaw = BigInteger.valueOf(100_000_000L),
                energyLimit = 50_000L,
                energyAvail = 50_000L,
                netLimit = 1500L,
                netAvail = 1500L,
                freeNetAvail = 1500L,
                stakedNetAvail = 0L,
            )
        }

        override suspend fun fetchTronPreparedInputs(
            from: String,
            to: String,
            asset: WalletAsset,
            amountRaw: BigInteger,
        ): TronPreparedInputs = TronPreparedInputs(
            overview = fetchTronOverview(from),
            params = com.nitrokey.wallet.data.TronChainParams(100L, 1000L),
            toActivated = true,
            simEnergyUsed = 65_000L,
        )

        override suspend fun fetchTronNowBlock(): TronReferenceBlock =
            TronReferenceBlock(12345L, "0000000000003039abcd", 1_700_000_000_000L)

        override suspend fun fetchTronTransactions(address: String): TxHistoryResult =
            TxHistoryResult(emptyList(), false)

        override suspend fun broadcastSignedTx(tx: PendingSignedTx): String = tx.txId
        override suspend fun queryTxStatus(chain: WalletChain, txId: String): TxChainStatus =
            TxChainStatus.ConfirmedSuccess(12346L)

        override suspend fun checkLatestAppRelease(
            currentVersionName: String,
            isDebugBuild: Boolean,
        ): AppUpdateCheckResult = AppUpdateCheckResult.UpdateAvailable(
            release = AppUpdateRelease(
                tagName = "android-v0.1.4",
                title = "android-v0.1.4",
                releaseNotes = "Release notes",
                publishedAt = null,
                htmlUrl = AppUpdateClient.RELEASES_PAGE_URL,
                apkAsset = AppUpdateAsset(
                    name = AppUpdateClient.RELEASE_APK_NAME,
                    sizeBytes = 4_000_000L,
                    downloadUrl = "https://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases/download/android-v0.1.4/app.apk",
                ),
                sha256SumsUrl = "https://github.com/Wenpiner/NitrokeyHSM2-Wallet/releases/download/android-v0.1.4/SHA256SUMS.txt",
            ),
        )

        override suspend fun downloadAndVerifyAppUpdate(
            release: AppUpdateRelease,
            onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        ): VerifiedUpdateApk {
            onProgress(2_000_000L, 4_000_000L)
            onProgress(4_000_000L, 4_000_000L)
            return VerifiedUpdateApk(
                file = File("/tmp/nitrokey-update.apk"),
                sha256Hex = "a".repeat(64),
                tagName = release.tagName,
            )
        }

        override fun close() {}
    }
}
