package com.nitrokey.wallet.data

import android.content.SharedPreferences
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.math.BigInteger
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class ChainRpcClientTest {

    private lateinit var server: MockWebServer

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun testConfig(
        apiKey: String? = null,
    ): NetworkConfig {
        val base = server.url("").toString().trimEnd('/')
        return NetworkConfig(
            ethRpcUrl = "$base/eth-rpc",
            bscRpcUrl = "$base/bsc-rpc",
            tronRpcUrl = "$base/tron",
            tronGridApiKey = apiKey,
            ethBlockscoutUrl = "$base/blockscout",
            bscExplorerApiUrl = "$base/bscscan",
        )
    }

    private fun createClient(
        config: NetworkConfig = testConfig(),
        tronGapMs: Long = 0L,
        tronRetryBaseMs: Long = 1L,
        requireHttps: Boolean = false,
        tronHistoryFallbackBaseUrl: String = server.url("/trongrid-fallback").toString().trimEnd('/'),
        clockMs: () -> Long = { System.currentTimeMillis() },
        sleeper: suspend (Long) -> Unit = {},
    ): ChainRpcClient = ChainRpcClient(
        httpClient = ChainRpcClient.defaultOkHttpClient(),
        configProvider = { config },
        tronGapMs = tronGapMs,
        tronRetryBaseMs = tronRetryBaseMs,
        requireHttps = requireHttps,
        tronHistoryFallbackBaseUrl = tronHistoryFallbackBaseUrl,
        clockMs = clockMs,
        sleeper = sleeper,
    )

    @Test
    fun `disables HTTP redirects and prevents API key leakage`() = runTest {
        server.enqueue(
            MockResponse()
                .setResponseCode(302)
                .addHeader("Location", server.url("/leaked").toString()),
        )

        val client = createClient(config = testConfig(apiKey = "secret-tron-key"))
        try {
            client.fetchTronNowBlock()
            fail("Expected HttpStatusException for 302 redirect")
        } catch (e: ChainRpcException.HttpStatusException) {
            assertEquals(302, e.statusCode)
        }
        assertEquals(1, server.requestCount)
        val req = server.takeRequest()
        assertEquals("secret-tron-key", req.getHeader("TRON-PRO-API-KEY"))
    }

    @Test
    fun `enforces HTTPS when requireHttps is true and in NetworkConfigStore`() = runTest {
        val client = createClient(requireHttps = true)
        try {
            client.verifyEvmChainId(WalletChain.ETH, server.url("/eth-rpc").toString())
            fail("Expected InvalidEndpointException for http:// URL")
        } catch (_: ChainRpcException.InvalidEndpointException) {
            // expected
        }
        assertEquals(0, server.requestCount)

        val store = NetworkConfigStore(InMemorySharedPreferences())
        assertEquals(ChainConstants.DEFAULT_ETH_RPC, store.load().ethRpcUrl)

        try {
            store.saveEthRpcUrl("http://insecure.example.com")
            fail("Expected IllegalArgumentException for http://")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        try {
            store.saveEthRpcUrl("https://user:pass@rpc.example.com")
            fail("Expected IllegalArgumentException for embedded credentials")
        } catch (_: IllegalArgumentException) {
            // expected
        }

        val saved = store.saveEthRpcUrl("https://custom-eth.example.com/v1/")
        assertEquals("https://custom-eth.example.com/v1", saved)
        store.saveTronGridApiKey("  my-key  ")
        assertEquals("my-key", store.load().tronGridApiKey)

        val restored = store.restoreDefaults()
        assertEquals(ChainConstants.DEFAULT_ETH_RPC, restored.ethRpcUrl)
        assertNull(restored.tronGridApiKey)
        assertEquals(ChainConstants.DEFAULT_ETH_RPC, store.load().ethRpcUrl)
    }

    @Test
    fun `validates eth_chainId 0x1 and 0x38 and rejects mismatches`() = runTest {
        server.enqueue(MockResponse().setBody("""{"jsonrpc":"2.0","id":1,"result":"0x1"}"""))
        server.enqueue(MockResponse().setBody("""{"jsonrpc":"2.0","id":2,"result":"0x38"}"""))
        server.enqueue(MockResponse().setBody("""{"jsonrpc":"2.0","id":3,"result":"0x38"}"""))

        val client = createClient()
        val ethUrl = server.url("/eth").toString()
        val bscUrl = server.url("/bsc").toString()

        assertEquals(1L, client.verifyEvmChainId(WalletChain.ETH, ethUrl))
        assertEquals(56L, client.verifyEvmChainId(WalletChain.BSC, bscUrl))

        try {
            client.verifyEvmChainId(WalletChain.ETH, bscUrl)
            fail("Expected ChainIdMismatchException")
        } catch (e: ChainRpcException.ChainIdMismatchException) {
            assertEquals("0x1", e.expectedChainId)
            assertEquals("0x38", e.actualChainId)
        }
    }

    @Test
    fun `applies native 21000 vs 1_3x gas limit, ERC20 1_3x gas limit, and 1_2x gasPrice`() = runTest {
        // Native ETH transfer where estimateGas <= 21_000 -> stays 21_000
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val body = request.body.readUtf8()
                return when {
                    "eth_getTransactionCount" in body ->
                        MockResponse().setBody("""{"jsonrpc":"2.0","id":1,"result":"0x5"}""")
                    "eth_gasPrice" in body ->
                        // 10 Gwei = 10_000_000_000 = 0x2540be400
                        MockResponse().setBody("""{"jsonrpc":"2.0","id":2,"result":"0x2540be400"}""")
                    "eth_estimateGas" in body && "0xa9059cbb" in body ->
                        // ERC-20 estimate = 50_000 = 0xc350 -> 50_000 * 1.3 = 65_000
                        MockResponse().setBody("""{"jsonrpc":"2.0","id":3,"result":"0xc350"}""")
                    "eth_estimateGas" in body && "\"value\":\"0x64\"" in body ->
                        // Native estimate = 21_000 = 0x5208 -> stays 21_000
                        MockResponse().setBody("""{"jsonrpc":"2.0","id":3,"result":"0x5208"}""")
                    "eth_estimateGas" in body ->
                        // Native estimate = 30_000 = 0x7530 -> 30_000 * 1.3 = 39_000
                        MockResponse().setBody("""{"jsonrpc":"2.0","id":3,"result":"0x7530"}""")
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val client = createClient()
        val from = "0x1111111111111111111111111111111111111111"
        val to = "0x2222222222222222222222222222222222222222"

        val nativeBase = client.prepareEvmTxParams(
            WalletChain.ETH, from, to, WalletAsset.NATIVE, BigInteger.valueOf(100),
        )
        assertEquals(5L, nativeBase.nonce)
        assertEquals(BigInteger.valueOf(12_000_000_000L), nativeBase.gasPriceWei)
        assertEquals(21_000L, nativeBase.gasLimit)

        val nativeHigher = client.prepareEvmTxParams(
            WalletChain.ETH, from, to, WalletAsset.NATIVE, BigInteger.valueOf(200),
        )
        assertEquals(39_000L, nativeHigher.gasLimit)

        val erc20 = client.prepareEvmTxParams(
            WalletChain.ETH, from, to, WalletAsset.USDT, BigInteger.valueOf(1_000_000),
        )
        assertEquals(65_000L, erc20.gasLimit)
    }

    @Test
    fun `falls back to BSC 45000-block eth_getLogs when Routescan tokentx returns 429`() = runTest {
        val ethGetLogsCount = AtomicInteger(0)
        val capturedBodies = Collections.synchronizedList(mutableListOf<String>())

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    "action=txlist" in path -> MockResponse().setBody(
                        """{"status":"1","message":"OK","result":[{"hash":"0xnative1","timeStamp":"1700000100","value":"1000000000000000000","from":"0x1111111111111111111111111111111111111111","to":"0x2222222222222222222222222222222222222222","isError":"0","txreceipt_status":"1"}]}""",
                    )
                    "action=tokentx" in path -> MockResponse().setResponseCode(429)
                    path == "/bsc-rpc" -> {
                        val body = request.body.readUtf8()
                        capturedBodies.add(body)
                        when {
                            "eth_blockNumber" in body ->
                                // 100_000 = 0x186a0; 100_000 - 45_000 = 55_000 = 0xd6d8
                                MockResponse().setBody("""{"jsonrpc":"2.0","id":1,"result":"0x186a0"}""")
                            "eth_getLogs" in body -> {
                                ethGetLogsCount.incrementAndGet()
                                // Return same self-transfer in both logs to verify deduplication
                                MockResponse().setBody(
                                    """{"jsonrpc":"2.0","id":2,"result":[{"transactionHash":"0xusdtlog1","logIndex":"0x0","blockNumber":"0x18690","blockTimestamp":"0x6553f100","topics":["${ChainConstants.ERC20_TRANSFER_TOPIC}","0x0000000000000000000000001111111111111111111111111111111111111111","0x0000000000000000000000003333333333333333333333333333333333333333"],"data":"0x0de0b6b3a7640000"}]}""",
                                )
                            }
                            else -> MockResponse().setResponseCode(404)
                        }
                    }
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val client = createClient()
        val history = client.fetchBscTransactions("0x1111111111111111111111111111111111111111")
        assertFalse(history.partial)
        assertEquals(2, ethGetLogsCount.get())
        assertTrue(capturedBodies.any { "\"fromBlock\":\"0xd6d8\"" in it })
        assertEquals(2, history.items.size)
        val usdtItem = history.items.first { it.assetSymbol == "USDT" }
        assertEquals("0xusdtlog1", usdtItem.hash)
        assertEquals(BigInteger("1000000000000000000"), usdtItem.amountRaw)
        assertEquals(TxDirection.OUT, usdtItem.direction)
    }

    @Test
    fun `Blockscout partial failure marks partial true when one endpoint fails`() = runTest {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    path.endsWith("/transactions") -> MockResponse().setBody(
                        """{"items":[{"hash":"0xeth1","timestamp":"2026-01-01T00:00:00Z","value":"500000000000000000","from":{"hash":"0xaaa"},"to":{"hash":"0xbbb"},"status":"ok"}]}""",
                    )
                    "token-transfers" in path -> MockResponse().setResponseCode(502)
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val client = createClient()
        val history = client.fetchEthTransactions("0xaaa")
        assertTrue(history.partial)
        assertEquals(1, history.items.size)
        assertEquals("ETH", history.items[0].assetSymbol)
        assertEquals(TxDirection.OUT, history.items[0].direction)
    }

    @Test
    fun `TRON serial rate limiter enforces 250ms gap and 429 exponential backoff`() = runTest {
        val nowMs = AtomicLong(1_000L)
        val sleeps = mutableListOf<Long>()
        var attempts = 0

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                attempts++
                return if (attempts <= 3) {
                    MockResponse().setResponseCode(429)
                } else {
                    MockResponse().setBody(
                        """{"blockID":"00000001abc","block_header":{"raw_data":{"number":1,"timestamp":1700000000000}}}""",
                    )
                }
            }
        }

        val client = createClient(
            config = testConfig(apiKey = "tron-pro-123"),
            tronGapMs = 250L,
            tronRetryBaseMs = 800L,
            clockMs = { nowMs.get() },
            sleeper = { ms ->
                sleeps.add(ms)
                nowMs.addAndGet(ms)
            },
        )

        val d1 = async { client.fetchTronNowBlock() }
        val d2 = async { client.fetchTronNowBlock() }
        val blk1 = d1.await()
        val blk2 = d2.await()

        assertEquals(1L, blk1.blockNumber)
        assertEquals(1L, blk2.blockNumber)
        // First request hit 3x 429 -> sleeps 800, 1600, 3200; second request waited 250ms gap
        assertEquals(listOf(800L, 1600L, 3200L, 250L), sleeps)
        assertEquals(5, server.requestCount)
        assertEquals("tron-pro-123", server.takeRequest().getHeader("TRON-PRO-API-KEY"))

        // Verify 4 consecutive 429s throws RateLimitedException after 3 retries
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse =
                MockResponse().setResponseCode(429)
        }
        try {
            client.fetchTronNowBlock()
            fail("Expected RateLimitedException")
        } catch (e: ChainRpcException.RateLimitedException) {
            assertEquals(429, e.statusCode)
        }
    }

    @Test
    fun `detects broadcast hash mismatch and tx status`() = runTest {
        server.enqueue(MockResponse().setBody("""{"jsonrpc":"2.0","id":1,"result":"0xdeadbeef"}"""))
        val client = createClient()

        try {
            client.broadcastEvmTx(WalletChain.ETH, "0xf86c", "0xcafebabe")
            fail("Expected TxHashMismatchException")
        } catch (e: ChainRpcException.TxHashMismatchException) {
            assertEquals("0xcafebabe", e.expectedHash)
            assertEquals("0xdeadbeef", e.actualHash)
        }

        // TRON broadcast txid mismatch throws TxHashMismatchException
        server.enqueue(MockResponse().setBody("""{"result":true,"txid":"tron_other_id"}"""))
        try {
            client.broadcastTronTx("0a02", "tron_expected_id")
            fail("Expected TxHashMismatchException for TRON")
        } catch (e: ChainRpcException.TxHashMismatchException) {
            assertEquals("tron_expected_id", e.expectedHash)
            assertEquals("tron_other_id", e.actualHash)
        }

        // Receipt null + tx non-null -> PendingInMempool
        server.enqueue(MockResponse().setBody("""{"jsonrpc":"2.0","id":2,"result":null}"""))
        server.enqueue(MockResponse().setBody("""{"jsonrpc":"2.0","id":3,"result":{"hash":"0xcafebabe"}}"""))
        assertEquals(TxChainStatus.PendingInMempool, client.queryEvmTxStatus(WalletChain.ETH, "0xcafebabe"))

        // PendingSignedTx retains tronExpirationMs directly
        val pending = PendingSignedTx(
            rawTxHex = "0102",
            txId = "tx123",
            from = "TFrom",
            tronExpirationMs = 1_700_000_600_000L,
            chain = WalletChain.TRON,
            asset = WalletAsset.USDT,
            to = "TTo",
            amount = "10.5",
        )
        assertEquals(1_700_000_600_000L, pending.tronExpirationMs)
    }

    @Test
    fun `distinguishes GrapheneOS Network permission denial from 429, 5xx, and timeouts`() {
        val secEx = ChainRpcClient.classifyNetworkFailure(SecurityException("Permission denied (missing INTERNET permission?)"))
        assertTrue(secEx is ChainRpcException.NetworkPermissionDeniedException)

        val eaccesEx = ChainRpcClient.classifyNetworkFailure(SocketException("socket failed: EACCES (Permission denied)"))
        assertTrue(eaccesEx is ChainRpcException.NetworkPermissionDeniedException)

        val timeoutEx = ChainRpcClient.classifyNetworkFailure(SocketTimeoutException("timeout"))
        assertTrue(timeoutEx is ChainRpcException.TimeoutException)
        assertFalse(timeoutEx is ChainRpcException.NetworkPermissionDeniedException)

        val genericIo = ChainRpcClient.classifyNetworkFailure(SocketException("Connection reset"))
        assertTrue(genericIo is ChainRpcException.NetworkIoException)
    }

    @Test
    fun `fetchTronOverview uses FullNode wallet endpoints without calling v1 accounts`() = runTest {
        val observedPaths = Collections.synchronizedList(mutableListOf<String>())
        var accountBody = """{"address":"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t","balance":25000000}"""
        var usdtHex = "0000000000000000000000000000000000000000000000000000000000989680" // 10_000_000 (10 USDT)

        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                observedPaths.add(path)
                return when (path) {
                    "/tron/wallet/getaccount" -> MockResponse().setBody(accountBody)
                    "/tron/wallet/getaccountresource" -> MockResponse().setBody(
                        """{"freeNetLimit":600,"freeNetUsed":100,"NetLimit":1000,"NetUsed":200,"EnergyLimit":50000,"EnergyUsed":5000}""",
                    )
                    "/tron/wallet/triggerconstantcontract" -> MockResponse().setBody(
                        """{"result":{"result":true},"constant_result":["$usdtHex"]}""",
                    )
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val client = createClient()
        val ov = client.fetchTronOverview("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        assertTrue(ov.activated)
        assertEquals(25_000_000L, ov.nativeSun)
        assertEquals(BigInteger.valueOf(10_000_000L), ov.usdtRaw)
        assertEquals(45_000L, ov.energyAvail)
        assertEquals(1300L, ov.netAvail)
        assertTrue(observedPaths.none { it.contains("/v1/accounts") })

        // Unactivated account returns {}
        accountBody = "{}"
        usdtHex = "0000000000000000000000000000000000000000000000000000000000000000"
        val unactivated = client.fetchTronOverview("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        assertFalse(unactivated.activated)
        assertEquals(0L, unactivated.nativeSun)
        assertEquals(BigInteger.ZERO, unactivated.usdtRaw)
    }

    @Test
    fun `fetchTronTransactions falls back to TronGrid when custom FullNode returns 404 or 400 on v1`() = runTest {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path.orEmpty()
                return when {
                    path.startsWith("/tron/v1/accounts/") -> MockResponse().setResponseCode(404)
                    path.startsWith("/trongrid-fallback/v1/accounts/") && path.contains("/transactions/trc20") ->
                        MockResponse().setBody(
                            """{"data":[{"transaction_id":"tron_usdt_1","block_timestamp":1700000002000,"from":"TFromAddr1111111111111111111111111","to":"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t","value":"5000000","token_info":{"decimals":6}}]}""",
                        )
                    path.startsWith("/trongrid-fallback/v1/accounts/") ->
                        MockResponse().setBody("""{"data":[]}""")
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }

        val client = createClient()
        val history = client.fetchTronTransactions("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        assertFalse(history.partial)
        assertEquals(1, history.items.size)
        assertEquals("tron_usdt_1", history.items[0].hash)
        assertEquals("USDT", history.items[0].assetSymbol)
        assertEquals(BigInteger.valueOf(5_000_000L), history.items[0].amountRaw)
    }

    private class InMemorySharedPreferences : SharedPreferences {
        private val data = linkedMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = data.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? = data[key] as? String ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = data[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = data[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = data[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = data[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = linkedMapOf<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply {}
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true }
            override fun commit(): Boolean {
                apply()
                return true
            }

            override fun apply() {
                if (clearAll) data.clear()
                for ((k, v) in pending) {
                    if (v == null) data.remove(k) else data[k] = v
                }
            }
        }
    }
}
