package com.nitrokey.wallet.data

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.io.InterruptedIOException
import java.math.BigInteger
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.math.max

sealed class ChainRpcException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause) {

    class NetworkPermissionDeniedException(
        message: String = "系统已关闭本应用的网络权限（Network），请在系统设置中允许联网后重试",
        cause: Throwable? = null,
    ) : ChainRpcException(message, cause)

    open class HttpStatusException(
        val statusCode: Int,
        message: String,
        cause: Throwable? = null,
    ) : ChainRpcException(message, cause)

    class RateLimitedException(
        statusCode: Int = 429,
        message: String = "请求过于频繁（HTTP 429），请稍后重试",
        cause: Throwable? = null,
    ) : HttpStatusException(statusCode, message, cause)

    class RpcErrorException(
        val code: Int? = null,
        message: String,
    ) : ChainRpcException(message)

    class ChainIdMismatchException(
        val expectedChainId: String,
        val actualChainId: String,
    ) : ChainRpcException("节点链 ID 不匹配：期望 $expectedChainId，实际返回 $actualChainId")

    class TxHashMismatchException(
        val expectedHash: String,
        val actualHash: String,
    ) : ChainRpcException("节点返回的交易哈希与本地不一致：$actualHash（预期 $expectedHash）")

    class BroadcastException(
        message: String,
    ) : ChainRpcException(message)

    class InvalidEndpointException(
        message: String,
    ) : ChainRpcException(message)

    class TimeoutException(
        message: String = "网络请求超时",
        cause: Throwable? = null,
    ) : ChainRpcException(message, cause)

    class NetworkIoException(
        message: String,
        cause: Throwable? = null,
    ) : ChainRpcException(message, cause)
}

class ChainRpcClient(
    httpClient: OkHttpClient = defaultOkHttpClient(),
    private val configProvider: () -> NetworkConfig = { NetworkConfig() },
    private val tronGapMs: Long = ChainConstants.TRON_RATE_LIMIT_GAP_MS,
    private val tronRetryBaseMs: Long = ChainConstants.TRON_RETRY_BASE_MS,
    private val requireHttps: Boolean = true,
    private val tronHistoryFallbackBaseUrl: String = ChainConstants.DEFAULT_TRONGRID_URL,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val sleeper: suspend (Long) -> Unit = { delay(it) },
) {
    private val safeClient: OkHttpClient = httpClient.newBuilder()
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val json = Json {
        ignoreUnknownKeys = true
        isLenient = true
    }

    private val rpcIdGen = AtomicLong(1L)
    private val tronMutex = Mutex()
    private var lastTronRequestEndMs: Long = 0L

    // =====================================================================
    // EVM (ETH / BSC)
    // =====================================================================

    suspend fun verifyEvmChainId(
        chain: WalletChain,
        customRpcUrl: String,
    ): Long {
        val expectedId = chain.evmChainId
            ?: throw IllegalArgumentException("仅支持校验 ETH / BSC 的 eth_chainId")
        val expectedHex = "0x" + expectedId.toString(16)
        val result = evmRpcCall(customRpcUrl, "eth_chainId", JsonArray(emptyList()))
        val actualHex = result.jsonPrimitive.contentOrNull?.trim()
            ?: throw ChainRpcException.RpcErrorException(message = "eth_chainId 返回为空")
        val actualId = runCatching { parseHexBigInt(actualHex).toLong() }.getOrElse {
            throw ChainRpcException.RpcErrorException(message = "eth_chainId 格式无效：$actualHex")
        }
        if (actualId != expectedId) {
            throw ChainRpcException.ChainIdMismatchException(expectedHex, actualHex)
        }
        return actualId
    }

    suspend fun fetchEvmOverview(
        chain: WalletChain,
        address: String,
    ): EvmOverview = coroutineScope {
        val usdtContract = usdtContractFor(chain)
        val balanceCall = buildJsonObject {
            put("to", usdtContract)
            put("data", "0x70a08231" + pad32(address))
        }
        val nativeDeferred = async {
            evmRpc(chain, "eth_getBalance", buildJsonArray {
                add(JsonPrimitive(address))
                add(JsonPrimitive("latest"))
            })
        }
        val usdtDeferred = async {
            evmRpc(chain, "eth_call", buildJsonArray {
                add(balanceCall)
                add(JsonPrimitive("latest"))
            })
        }
        val nativeHex = nativeDeferred.await().jsonPrimitive.contentOrNull ?: "0x0"
        val usdtHex = usdtDeferred.await().jsonPrimitive.contentOrNull ?: "0x0"
        EvmOverview(
            nativeWei = parseHexBigInt(nativeHex),
            usdtRaw = parseHexBigInt(usdtHex),
        )
    }

    suspend fun prepareEvmTxParams(
        chain: WalletChain,
        from: String,
        to: String,
        asset: WalletAsset,
        amountRaw: BigInteger,
    ): EvmPreparedTx = coroutineScope {
        require(chain.isEvm) { "非 EVM 链不支持 prepareEvmTxParams" }
        val isUsdt = asset == WalletAsset.USDT
        val usdtContract = usdtContractFor(chain)

        val nonceDeferred = async {
            evmRpc(chain, "eth_getTransactionCount", buildJsonArray {
                add(JsonPrimitive(from))
                add(JsonPrimitive("pending"))
            })
        }
        val gasPriceDeferred = async {
            evmRpc(chain, "eth_gasPrice", JsonArray(emptyList()))
        }

        val callObj = if (isUsdt) {
            buildJsonObject {
                put("from", from)
                put("to", usdtContract)
                put("data", erc20TransferData(to, amountRaw))
            }
        } else {
            buildJsonObject {
                put("from", from)
                put("to", to)
                put("value", "0x" + amountRaw.toString(16))
            }
        }

        val estGasHex = evmRpc(chain, "eth_estimateGas", buildJsonArray { add(callObj) })
            .jsonPrimitive.contentOrNull ?: "0x0"
        val estGas = parseHexBigInt(estGasHex).toLong()
        val gasLimit = if (isUsdt) {
            estGas * 13L / 10L
        } else {
            if (estGas <= ChainConstants.EVM_NATIVE_BASE_GAS) {
                ChainConstants.EVM_NATIVE_BASE_GAS
            } else {
                estGas * 13L / 10L
            }
        }

        val nonceHex = nonceDeferred.await().jsonPrimitive.contentOrNull ?: "0x0"
        val rawGasPriceHex = gasPriceDeferred.await().jsonPrimitive.contentOrNull ?: "0x0"
        val gasPriceWei = parseHexBigInt(rawGasPriceHex) * BigInteger.valueOf(12L) / BigInteger.TEN

        EvmPreparedTx(
            nonce = parseHexBigInt(nonceHex).toLong(),
            gasPriceWei = gasPriceWei,
            gasLimit = gasLimit,
        )
    }

    suspend fun broadcastEvmTx(
        chain: WalletChain,
        rawTxHex: String,
        expectedTxId: String,
    ): String {
        val result = evmRpc(chain, "eth_sendRawTransaction", buildJsonArray {
            add(JsonPrimitive(rawTxHex))
        })
        val actualHash = result.jsonPrimitive.contentOrNull?.trim()
            ?: throw ChainRpcException.BroadcastException("节点未返回交易哈希")
        if (actualHash.isEmpty()) {
            throw ChainRpcException.BroadcastException("节点返回空交易哈希")
        }
        if (!actualHash.equals(expectedTxId.trim(), ignoreCase = true)) {
            throw ChainRpcException.TxHashMismatchException(expectedTxId.trim(), actualHash)
        }
        return actualHash
    }

    suspend fun queryEvmTxStatus(
        chain: WalletChain,
        txHash: String,
    ): TxChainStatus {
        val receiptEl = evmRpc(chain, "eth_getTransactionReceipt", buildJsonArray {
            add(JsonPrimitive(txHash))
        })
        if (receiptEl is JsonObject) {
            val blockHex = receiptEl["blockNumber"]?.jsonPrimitive?.contentOrNull
            val blockNum = blockHex?.let { parseHexBigInt(it).toLong() }
            val statusHex = receiptEl["status"]?.jsonPrimitive?.contentOrNull?.lowercase()
            return if (statusHex == "0x0") {
                TxChainStatus.ConfirmedFailed(blockNum)
            } else {
                TxChainStatus.ConfirmedSuccess(blockNum)
            }
        }
        val txEl = evmRpc(chain, "eth_getTransactionByHash", buildJsonArray {
            add(JsonPrimitive(txHash))
        })
        return if (txEl is JsonObject) {
            TxChainStatus.PendingInMempool
        } else {
            TxChainStatus.NotFound
        }
    }

    suspend fun fetchEthTransactions(
        address: String,
        limit: Int = 5,
    ): TxHistoryResult {
        val cfg = configProvider()
        val base = cfg.ethBlockscoutUrl.trimEnd('/')
        val me = address.lowercase()

        val (txsResp, tokenResp, partial) = settleBoth(
            {
                val raw = getString("$base/addresses/$address/transactions", timeoutMs = 40_000L)
                json.decodeFromString<BlockscoutTxListResponse>(raw)
            },
            {
                val raw = getString(
                    "$base/addresses/$address/token-transfers?type=ERC-20&token=${ChainConstants.ETH_USDT_CONTRACT}",
                    timeoutMs = 40_000L,
                )
                json.decodeFromString<BlockscoutTokenTransferResponse>(raw)
            },
        )

        val records = mutableListOf<TxRecord>()
        for (item in txsResp?.items.orEmpty()) {
            val valStr = item.value?.trim()
            if (valStr.isNullOrEmpty() || valStr == "0") continue
            val from = item.from?.hash.orEmpty()
            val to = item.to?.hash.orEmpty()
            records.add(
                TxRecord(
                    hash = item.hash,
                    timestampMs = parseIsoTimestampMs(item.timestamp),
                    assetSymbol = "ETH",
                    from = from,
                    to = to,
                    amountRaw = valStr.toBigIntegerOrNull() ?: BigInteger.ZERO,
                    decimals = 18,
                    failed = !item.status.isNullOrEmpty() && item.status != "ok",
                    direction = directionOf(from.lowercase(), to.lowercase(), me),
                ),
            )
        }
        for (item in tokenResp?.items.orEmpty()) {
            val from = item.from?.hash.orEmpty()
            val to = item.to?.hash.orEmpty()
            val amount = item.total?.value?.toBigIntegerOrNull() ?: BigInteger.ZERO
            val decimals = item.total?.decimals?.toIntOrNull() ?: 6
            records.add(
                TxRecord(
                    hash = item.transactionHash,
                    timestampMs = parseIsoTimestampMs(item.timestamp),
                    assetSymbol = "USDT",
                    from = from,
                    to = to,
                    amountRaw = amount,
                    decimals = decimals,
                    failed = false,
                    direction = directionOf(from.lowercase(), to.lowercase(), me),
                ),
            )
        }

        return TxHistoryResult(
            items = records.sortedByDescending { it.timestampMs }.take(limit),
            partial = partial,
        )
    }

    suspend fun fetchBscTransactions(
        address: String,
        limit: Int = 5,
    ): TxHistoryResult {
        val cfg = configProvider()
        val apiBase = cfg.bscExplorerApiUrl.trimEnd('/')
        val me = address.lowercase()

        val (nativeRows, tokenRecords, partial) = settleBoth(
            {
                fetchEtherscanList(
                    "$apiBase?module=account&action=txlist&address=$address&page=1&offset=20&sort=desc",
                )
            },
            {
                try {
                    val rows = fetchEtherscanList(
                        "$apiBase?module=account&action=tokentx&contractaddress=${ChainConstants.BSC_USDT_CONTRACT}&address=$address&page=1&offset=20&sort=desc",
                    )
                    rows.map { row ->
                        val from = row.from
                        val to = row.to
                        TxRecord(
                            hash = row.hash,
                            timestampMs = (row.timeStamp.toLongOrNull() ?: 0L) * 1000L,
                            assetSymbol = "USDT",
                            from = from,
                            to = to,
                            amountRaw = row.value.toBigIntegerOrNull() ?: BigInteger.ZERO,
                            decimals = row.tokenDecimal?.toIntOrNull() ?: 18,
                            failed = false,
                            direction = directionOf(from.lowercase(), to.lowercase(), me),
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: ChainRpcException.NetworkPermissionDeniedException) {
                    throw e
                } catch (_: Exception) {
                    fetchBscUsdtLogsFallback(address)
                }
            },
        )

        val records = mutableListOf<TxRecord>()
        for (row in nativeRows.orEmpty()) {
            val valStr = row.value.trim()
            if (valStr.isEmpty() || valStr == "0") continue
            val from = row.from
            val to = row.to
            val failed = row.isError == "1" ||
                (!row.txReceiptStatus.isNullOrEmpty() && row.txReceiptStatus != "1")
            records.add(
                TxRecord(
                    hash = row.hash,
                    timestampMs = (row.timeStamp.toLongOrNull() ?: 0L) * 1000L,
                    assetSymbol = "BNB",
                    from = from,
                    to = to,
                    amountRaw = valStr.toBigIntegerOrNull() ?: BigInteger.ZERO,
                    decimals = 18,
                    failed = failed,
                    direction = directionOf(from.lowercase(), to.lowercase(), me),
                ),
            )
        }
        records.addAll(tokenRecords.orEmpty())

        return TxHistoryResult(
            items = records.sortedByDescending { it.timestampMs }.take(limit),
            partial = partial,
        )
    }

    suspend fun fetchBscUsdtLogsFallback(address: String): List<TxRecord> = coroutineScope {
        val latestHex = evmRpc(WalletChain.BSC, "eth_blockNumber", JsonArray(emptyList()))
            .jsonPrimitive.contentOrNull ?: "0x0"
        val latest = parseHexBigInt(latestHex).toLong()
        val fromBlock = "0x" + max(0L, latest - ChainConstants.BSC_LOG_FALLBACK_BLOCKS).toString(16)
        val topicAddr = "0x" + pad32(address)
        val me = address.lowercase()

        val outFilter = buildJsonObject {
            put("fromBlock", fromBlock)
            put("toBlock", "latest")
            put("address", ChainConstants.BSC_USDT_CONTRACT)
            put(
                "topics",
                buildJsonArray {
                    add(JsonPrimitive(ChainConstants.ERC20_TRANSFER_TOPIC))
                    add(JsonPrimitive(topicAddr))
                },
            )
        }
        val inFilter = buildJsonObject {
            put("fromBlock", fromBlock)
            put("toBlock", "latest")
            put("address", ChainConstants.BSC_USDT_CONTRACT)
            put(
                "topics",
                buildJsonArray {
                    add(JsonPrimitive(ChainConstants.ERC20_TRANSFER_TOPIC))
                    add(JsonNull)
                    add(JsonPrimitive(topicAddr))
                },
            )
        }

        val outDeferred = async {
            evmRpc(WalletChain.BSC, "eth_getLogs", buildJsonArray { add(outFilter) })
        }
        val inDeferred = async {
            evmRpc(WalletChain.BSC, "eth_getLogs", buildJsonArray { add(inFilter) })
        }

        val outLogs = json.decodeFromJsonElement(
            kotlinx.serialization.builtins.ListSerializer(EvmLogDto.serializer()),
            outDeferred.await(),
        )
        val inLogs = json.decodeFromJsonElement(
            kotlinx.serialization.builtins.ListSerializer(EvmLogDto.serializer()),
            inDeferred.await(),
        )

        val seen = HashSet<String>()
        val items = mutableListOf<TxRecord>()
        val now = clockMs()
        for (log in outLogs + inLogs) {
            val dedupKey = "${log.transactionHash}:${log.logIndex}"
            if (!seen.add(dedupKey)) continue
            val from = "0x" + log.topics.getOrNull(1).orEmpty().takeLast(40)
            val to = "0x" + log.topics.getOrNull(2).orEmpty().takeLast(40)
            val blk = log.blockNumber?.let { parseHexBigInt(it).toLong() } ?: latest
            val ts = log.blockTimestamp?.let { parseHexBigInt(it).toLong() * 1000L }
                ?: (now - max(0L, latest - blk) * 750L)
            items.add(
                TxRecord(
                    hash = log.transactionHash,
                    timestampMs = ts,
                    assetSymbol = "USDT",
                    from = from,
                    to = to,
                    amountRaw = parseHexBigInt(log.data),
                    decimals = 18,
                    failed = false,
                    direction = directionOf(from.lowercase(), to.lowercase(), me),
                ),
            )
        }
        items
    }

    // =====================================================================
    // TRON (250 ms serial limiter + 429 exponential backoff)
    // =====================================================================

    suspend fun fetchTronOverview(address: String): TronOverview = coroutineScope {
        val addrHex = TronAddressCodec.base58ToHex(address)
        val balanceOfParamHex = pad32(addrHex.removePrefix("41"))

        val accDeferred = async {
            tronPost(
                "/wallet/getaccount",
                buildJsonObject {
                    put("address", address)
                    put("visible", true)
                },
            )
        }
        val resDeferred = async {
            tronPost(
                "/wallet/getaccountresource",
                buildJsonObject {
                    put("address", address)
                    put("visible", true)
                },
            )
        }
        val usdtDeferred = async {
            tronPost(
                "/wallet/triggerconstantcontract",
                buildJsonObject {
                    put("owner_address", ChainConstants.TRON_USDT_CONTRACT)
                    put("contract_address", ChainConstants.TRON_USDT_CONTRACT)
                    put("function_selector", "balanceOf(address)")
                    put("parameter", balanceOfParamHex)
                    put("visible", true)
                },
            )
        }

        val accObj = json.parseToJsonElement(accDeferred.await()).jsonObject
        val resResp = json.decodeFromString<TronAccountResourceResponse>(resDeferred.await())
        val usdtResp = json.decodeFromString<TronTriggerConstantResponse>(usdtDeferred.await())

        if (usdtResp.result?.result == false) {
            val msg = decodeHexMsg(usdtResp.result.message.orEmpty())
            throw ChainRpcException.RpcErrorException(message = "查询 TRON USDT 余额失败：$msg")
        }

        val activated = accObj.isNotEmpty() && (accObj["address"] != null || accObj["balance"] != null)
        val nativeSun = accObj["balance"]?.jsonPrimitive?.contentOrNull?.toLongOrNull() ?: 0L
        val usdt = usdtResp.constantResult.firstOrNull()?.let(::parseHexBigInt) ?: BigInteger.ZERO

        val freeNetAvail = max(0L, resResp.freeNetLimit - resResp.freeNetUsed)
        val stakedNetAvail = max(0L, resResp.netLimit - resResp.netUsed)
        val energyAvail = max(0L, resResp.energyLimit - resResp.energyUsed)

        TronOverview(
            activated = activated,
            nativeSun = nativeSun,
            usdtRaw = usdt,
            energyLimit = resResp.energyLimit,
            energyAvail = energyAvail,
            netLimit = resResp.freeNetLimit + resResp.netLimit,
            netAvail = freeNetAvail + stakedNetAvail,
            freeNetAvail = freeNetAvail,
            stakedNetAvail = stakedNetAvail,
        )
    }

    suspend fun fetchTronPreparedInputs(
        from: String,
        to: String,
        asset: WalletAsset,
        amountRaw: BigInteger,
    ): TronPreparedInputs = coroutineScope {
        val ovDeferred = async { fetchTronOverview(from) }
        val paramsDeferred = async { tronPost("/wallet/getchainparameters", buildJsonObject {}) }
        val toAccDeferred = async {
            tronPost(
                "/wallet/getaccount",
                buildJsonObject {
                    put("address", to)
                    put("visible", true)
                },
            )
        }

        val overview = ovDeferred.await()
        val paramsResp = json.decodeFromString<TronChainParametersResponse>(paramsDeferred.await())
        val toAccObj = json.parseToJsonElement(toAccDeferred.await()).jsonObject

        val energyFee = paramsResp.chainParameter
            .firstOrNull { it.key == "getEnergyFee" }?.value ?: 100L
        val netFee = paramsResp.chainParameter
            .firstOrNull { it.key == "getTransactionFee" }?.value ?: 1000L
        val toActivated = toAccObj.isNotEmpty()

        val simEnergyUsed = if (asset == WalletAsset.USDT) {
            val toHex = TronAddressCodec.base58ToHex(to)
            val paramHex = pad32(toHex.removePrefix("41")) +
                amountRaw.toString(16).padStart(64, '0')
            val simRaw = tronPost(
                "/wallet/triggerconstantcontract",
                buildJsonObject {
                    put("owner_address", from)
                    put("contract_address", ChainConstants.TRON_USDT_CONTRACT)
                    put("visible", true)
                    put("function_selector", "transfer(address,uint256)")
                    put("parameter", paramHex)
                },
            )
            val sim = json.decodeFromString<TronTriggerConstantResponse>(simRaw)
            val failed = sim.result?.result != true ||
                sim.transaction?.ret?.firstOrNull()?.ret == "FAILED"
            if (failed) {
                val msg = decodeHexMsg(sim.result?.message.orEmpty())
                throw ChainRpcException.RpcErrorException(
                    message = "合约模拟执行失败（转账会被回滚并扣费）：$msg",
                )
            }
            sim.energyUsed ?: 65_000L
        } else {
            0L
        }

        TronPreparedInputs(
            overview = overview,
            params = TronChainParams(energyFeeSun = energyFee, netFeeSun = netFee),
            toActivated = toActivated,
            simEnergyUsed = simEnergyUsed,
        )
    }

    suspend fun fetchTronNowBlock(): TronReferenceBlock {
        val raw = tronPost("/wallet/getnowblock", buildJsonObject {})
        val blk = json.decodeFromString<TronNowBlockResponse>(raw)
        val header = blk.blockHeader?.rawData
        if (blk.blockID.isBlank() || header == null) {
            throw ChainRpcException.RpcErrorException(message = "获取 TRON 最新区块失败")
        }
        return TronReferenceBlock(
            blockNumber = header.number,
            blockIdHex = blk.blockID,
            blockTimestampMs = header.timestamp,
        )
    }

    suspend fun broadcastTronTx(
        rawTxHex: String,
        expectedTxId: String,
    ): String {
        val raw = tronPost(
            "/wallet/broadcasthex",
            buildJsonObject { put("transaction", rawTxHex) },
        )
        val resp = json.decodeFromString<TronBroadcastResponse>(raw)
        if (!resp.result) {
            val codePart = resp.code ?: "广播失败"
            val msgPart = resp.message?.takeIf { it.isNotBlank() }?.let { "：" + decodeHexMsg(it) } ?: ""
            throw ChainRpcException.BroadcastException("$codePart$msgPart")
        }
        val actualTxId = resp.txid?.trim().orEmpty()
        if (actualTxId.isNotEmpty() && !actualTxId.equals(expectedTxId.trim(), ignoreCase = true)) {
            throw ChainRpcException.TxHashMismatchException(expectedTxId.trim(), actualTxId)
        }
        return actualTxId.ifEmpty { expectedTxId.trim() }
    }

    suspend fun queryTronTxStatus(txId: String): TxChainStatus {
        val infoRaw = tronPost(
            "/wallet/gettransactioninfobyid",
            buildJsonObject { put("value", txId) },
        )
        val info = json.decodeFromString<TronTxInfoResponse>(infoRaw)
        if (!info.id.isNullOrBlank() || info.blockNumber != null) {
            val receiptResult = info.receipt?.result
            return if (receiptResult != null && receiptResult != "SUCCESS") {
                TxChainStatus.ConfirmedFailed(
                    blockNumber = info.blockNumber,
                    reason = receiptResult,
                )
            } else {
                TxChainStatus.ConfirmedSuccess(blockNumber = info.blockNumber)
            }
        }

        val txRaw = tronPost(
            "/wallet/gettransactionbyid",
            buildJsonObject { put("value", txId) },
        )
        val tx = json.decodeFromString<TronTxItem>(txRaw)
        if (tx.txID.isNotBlank()) {
            val ret = tx.ret.firstOrNull()?.contractRet
            return if (ret != null && ret != "SUCCESS") {
                TxChainStatus.ConfirmedFailed(reason = ret)
            } else {
                TxChainStatus.PendingInMempool
            }
        }
        return TxChainStatus.NotFound
    }

    suspend fun fetchTronTransactions(
        address: String,
        limit: Int = 5,
    ): TxHistoryResult {
        val meHex = TronAddressCodec.base58ToHex(address).lowercase()
        val (txResp, trc20Resp, partial) = settleBoth(
            {
                val raw = tronV1GetWithFallback("/v1/accounts/$address/transactions?limit=30&only_confirmed=true")
                json.decodeFromString<TronTxListResponse>(raw)
            },
            {
                val raw = tronV1GetWithFallback(
                    "/v1/accounts/$address/transactions/trc20?limit=10&contract_address=${ChainConstants.TRON_USDT_CONTRACT}",
                )
                json.decodeFromString<TronTrc20ListResponse>(raw)
            },
        )

        val records = mutableListOf<TxRecord>()
        for (t in txResp?.data.orEmpty()) {
            val contract = t.rawData?.contract?.firstOrNull() ?: continue
            if (contract.type != "TransferContract") continue
            val value = contract.parameter?.value ?: continue
            val fromHex = value.ownerAddress.removePrefix("0x").removePrefix("0X").lowercase()
            val toHex = value.toAddress.removePrefix("0x").removePrefix("0X").lowercase()
            val contractRet = t.ret.firstOrNull()?.contractRet ?: "SUCCESS"
            records.add(
                TxRecord(
                    hash = t.txID,
                    timestampMs = t.blockTimestamp,
                    assetSymbol = "TRX",
                    from = TronAddressCodec.hexToBase58OrRaw(fromHex),
                    to = TronAddressCodec.hexToBase58OrRaw(toHex),
                    amountRaw = BigInteger.valueOf(value.amount),
                    decimals = 6,
                    failed = contractRet != "SUCCESS",
                    direction = directionOf(fromHex, toHex, meHex),
                ),
            )
        }
        for (t in trc20Resp?.data.orEmpty()) {
            records.add(
                TxRecord(
                    hash = t.transactionId,
                    timestampMs = t.blockTimestamp,
                    assetSymbol = "USDT",
                    from = t.from,
                    to = t.to,
                    amountRaw = t.value.toBigIntegerOrNull() ?: BigInteger.ZERO,
                    decimals = t.tokenInfo?.decimals ?: 6,
                    failed = false,
                    direction = directionOf(t.from, t.to, address),
                ),
            )
        }

        return TxHistoryResult(
            items = records.sortedByDescending { it.timestampMs }.take(limit),
            partial = partial,
        )
    }

    // =====================================================================
    // Internal transport helpers
    // =====================================================================

    private suspend fun evmRpc(
        chain: WalletChain,
        method: String,
        params: JsonElement,
    ): JsonElement {
        val cfg = configProvider()
        val url = if (chain == WalletChain.BSC) cfg.bscRpcUrl else cfg.ethRpcUrl
        return evmRpcCall(url, method, params)
    }

    private suspend fun evmRpcCall(
        url: String,
        method: String,
        params: JsonElement,
    ): JsonElement {
        val payload = json.encodeToString(
            JsonRpcRequest.serializer(),
            JsonRpcRequest(
                id = rpcIdGen.getAndIncrement(),
                method = method,
                params = params,
            ),
        )
        val raw = postJsonString(url, payload, headers = emptyMap(), timeoutMs = 15_000L)
        val parsed = json.decodeFromString<JsonRpcResponse>(raw)
        parsed.error?.let { err ->
            throw ChainRpcException.RpcErrorException(err.code, err.message)
        }
        return parsed.result ?: JsonNull
    }

    private suspend fun fetchEtherscanList(url: String): List<EtherscanTxItem> {
        val raw = getString(url, timeoutMs = 30_000L)
        val resp = json.decodeFromString<EtherscanListResponse>(raw)
        val resultEl = resp.result
        if (resultEl is JsonArray) {
            return json.decodeFromJsonElement(
                kotlinx.serialization.builtins.ListSerializer(EtherscanTxItem.serializer()),
                resultEl,
            )
        }
        val msg = resp.message.orEmpty()
        if (resp.status == "0" && msg.contains("no transactions", ignoreCase = true)) {
            return emptyList()
        }
        val strErr = (resultEl as? JsonPrimitive)?.contentOrNull?.takeIf { it.isNotBlank() }
        throw ChainRpcException.RpcErrorException(message = strErr ?: msg.ifBlank { "查询失败" })
    }

    private suspend fun tronV1GetWithFallback(pathAndQuery: String): String {
        val cfg = configProvider()
        val base = cfg.tronRpcUrl.trimEnd('/')
        val fallbackBase = tronHistoryFallbackBaseUrl.trimEnd('/')
        return try {
            tronGet(pathAndQuery)
        } catch (e: ChainRpcException.HttpStatusException) {
            if (e.statusCode in setOf(400, 404, 405, 501) &&
                fallbackBase.isNotEmpty() &&
                !base.equals(fallbackBase, ignoreCase = true)
            ) {
                tronQueuedExecute {
                    val headers = tronHeaders(cfg.tronGridApiKey)
                    getString("$fallbackBase$pathAndQuery", headers = headers, timeoutMs = 15_000L)
                }
            } else {
                throw e
            }
        }
    }

    private suspend fun tronGet(pathAndQuery: String): String {
        val cfg = configProvider()
        val base = cfg.tronRpcUrl.trimEnd('/')
        return tronQueuedExecute {
            val headers = tronHeaders(cfg.tronGridApiKey)
            getString("$base$pathAndQuery", headers = headers, timeoutMs = 15_000L)
        }
    }

    private suspend fun tronPost(
        path: String,
        body: JsonObject,
    ): String {
        val cfg = configProvider()
        val base = cfg.tronRpcUrl.trimEnd('/')
        val bodyStr = json.encodeToString(JsonObject.serializer(), body)
        return tronQueuedExecute {
            val headers = tronHeaders(cfg.tronGridApiKey)
            postJsonString("$base$path", bodyStr, headers = headers, timeoutMs = 15_000L)
        }
    }

    private fun tronHeaders(apiKey: String?): Map<String, String> {
        val trimmed = apiKey?.trim().orEmpty()
        return if (trimmed.isNotEmpty()) {
            mapOf("TRON-PRO-API-KEY" to trimmed)
        } else {
            emptyMap()
        }
    }

    private suspend fun <T> tronQueuedExecute(block: suspend () -> T): T {
        return tronMutex.withLock {
            if (lastTronRequestEndMs > 0L && tronGapMs > 0L) {
                val elapsed = clockMs() - lastTronRequestEndMs
                if (elapsed < tronGapMs) {
                    sleeper(tronGapMs - elapsed)
                }
            }
            try {
                for (attempt in 0..ChainConstants.TRON_MAX_429_RETRIES) {
                    try {
                        return@withLock block()
                    } catch (e: ChainRpcException.RateLimitedException) {
                        if (attempt >= ChainConstants.TRON_MAX_429_RETRIES) {
                            throw ChainRpcException.RateLimitedException(
                                statusCode = 429,
                                message = "TronGrid 请求过于频繁，请稍后刷新",
                                cause = e,
                            )
                        }
                        val backoffMs = tronRetryBaseMs * (1L shl attempt)
                        sleeper(backoffMs)
                    }
                }
                throw ChainRpcException.RateLimitedException(429, "TronGrid 请求过于频繁，请稍后刷新")
            } finally {
                lastTronRequestEndMs = clockMs()
            }
        }
    }

    private suspend fun getString(
        url: String,
        headers: Map<String, String> = emptyMap(),
        timeoutMs: Long = 25_000L,
    ): String {
        validateEndpointUrl(url)
        val builder = Request.Builder().url(url).get()
        for ((k, v) in headers) {
            builder.header(k, v)
        }
        return executeRequest(builder.build(), timeoutMs)
    }

    private suspend fun postJsonString(
        url: String,
        jsonBody: String,
        headers: Map<String, String> = emptyMap(),
        timeoutMs: Long = 25_000L,
    ): String {
        validateEndpointUrl(url)
        val builder = Request.Builder()
            .url(url)
            .post(jsonBody.toRequestBody(JSON_MEDIA_TYPE))
        for ((k, v) in headers) {
            builder.header(k, v)
        }
        return executeRequest(builder.build(), timeoutMs)
    }

    private fun validateEndpointUrl(url: String) {
        val parsed = url.toHttpUrlOrNull()
            ?: throw ChainRpcException.InvalidEndpointException("无效的节点 URL: $url")
        if (requireHttps && !parsed.isHttps) {
            throw ChainRpcException.InvalidEndpointException("仅允许 HTTPS 节点连接：$url")
        }
    }

    private suspend fun executeRequest(request: Request, timeoutMs: Long): String {
        val callClient = if (safeClient.readTimeoutMillis.toLong() == timeoutMs) {
            safeClient
        } else {
            safeClient.newBuilder()
                .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
                .callTimeout(timeoutMs + 5_000L, TimeUnit.MILLISECONDS)
                .build()
        }
        val response = try {
            callClient.newCall(request).awaitResponse()
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            throw classifyNetworkFailure(t)
        }

        return response.use { resp ->
            val code = resp.code
            val bodyStr = resp.body?.string().orEmpty()
            if (resp.isRedirect) {
                throw ChainRpcException.HttpStatusException(
                    statusCode = code,
                    message = "安全策略禁止 HTTP 重定向（HTTP $code）",
                )
            }
            if (code == 429) {
                throw ChainRpcException.RateLimitedException(
                    statusCode = 429,
                    message = "上游节点限流（HTTP 429）",
                )
            }
            if (!resp.isSuccessful) {
                throw ChainRpcException.HttpStatusException(
                    statusCode = code,
                    message = "HTTP $code",
                )
            }
            bodyStr
        }
    }

    private suspend fun <A, B> settleBoth(
        taskA: suspend () -> A,
        taskB: suspend () -> B,
    ): Triple<A?, B?, Boolean> = coroutineScope {
        val defA = async { runCatching { taskA() } }
        val defB = async { runCatching { taskB() } }
        val resA = defA.await()
        val resB = defB.await()

        resA.exceptionOrNull()?.let { ex ->
            if (ex is CancellationException) throw ex
            if (ex is ChainRpcException.NetworkPermissionDeniedException) throw ex
        }
        resB.exceptionOrNull()?.let { ex ->
            if (ex is CancellationException) throw ex
            if (ex is ChainRpcException.NetworkPermissionDeniedException) throw ex
        }

        if (resA.isFailure && resB.isFailure) {
            throw resA.exceptionOrNull()!!
        }
        Triple(
            resA.getOrNull(),
            resB.getOrNull(),
            resA.isFailure || resB.isFailure,
        )
    }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private const val EACCES = 13
        private const val EPERM = 1

        fun defaultOkHttpClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(40, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()

        internal fun classifyNetworkFailure(t: Throwable): ChainRpcException {
            var cur: Throwable? = t
            while (cur != null) {
                if (isPermissionDeniedThrowable(cur)) {
                    return ChainRpcException.NetworkPermissionDeniedException(cause = t)
                }
                if (cur is SocketTimeoutException ||
                    (cur is InterruptedIOException && cur.message?.contains("timeout", ignoreCase = true) == true)
                ) {
                    return ChainRpcException.TimeoutException(cause = t)
                }
                cur = cur.cause
            }
            return ChainRpcException.NetworkIoException(t.message ?: "网络请求失败", t)
        }

        private fun isPermissionDeniedThrowable(t: Throwable): Boolean {
            if (t is SecurityException) return true
            if (t.javaClass.name == "android.system.ErrnoException") {
                val errno = runCatching { t.javaClass.getField("errno").getInt(t) }.getOrNull()
                if (errno == EACCES || errno == EPERM) return true
            }
            val msg = t.message.orEmpty()
            return msg.contains("EACCES", ignoreCase = true) ||
                msg.contains("EPERM", ignoreCase = true) ||
                msg.contains("Permission denied", ignoreCase = true) ||
                msg.contains("Operation not permitted", ignoreCase = true)
        }

        internal fun pad32(hex: String): String =
            hex.removePrefix("0x").removePrefix("0X").lowercase().padStart(64, '0')

        internal fun erc20TransferData(to: String, amountRaw: BigInteger): String =
            "0xa9059cbb" + pad32(to) + amountRaw.toString(16).padStart(64, '0')

        internal fun parseHexBigInt(hex: String): BigInteger {
            val clean = hex.trim().removePrefix("0x").removePrefix("0X")
            if (clean.isEmpty()) return BigInteger.ZERO
            return BigInteger(clean, 16)
        }

        internal fun directionOf(from: String, to: String, me: String): TxDirection = when {
            from == me && to == me -> TxDirection.SELF
            from == me -> TxDirection.OUT
            else -> TxDirection.IN
        }

        internal fun parseIsoTimestampMs(iso: String): Long =
            runCatching { Instant.parse(iso).toEpochMilli() }.getOrDefault(0L)

        internal fun decodeHexMsg(raw: String): String {
            val clean = raw.removePrefix("0x").removePrefix("0X")
            if (clean.isEmpty() || clean.length % 2 != 0 || !clean.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                return raw
            }
            return runCatching {
                val bytes = ByteArray(clean.length / 2) { i ->
                    clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                bytes.toString(Charsets.UTF_8)
            }.getOrDefault(raw)
        }

        private fun usdtContractFor(chain: WalletChain): String = when (chain) {
            WalletChain.ETH -> ChainConstants.ETH_USDT_CONTRACT
            WalletChain.BSC -> ChainConstants.BSC_USDT_CONTRACT
            WalletChain.TRON -> ChainConstants.TRON_USDT_CONTRACT
        }
    }
}

private suspend fun Call.awaitResponse(): Response = suspendCancellableCoroutine { cont ->
    cont.invokeOnCancellation { cancel() }
    enqueue(
        object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                if (cont.isActive) cont.resumeWithException(e)
            }

            override fun onResponse(call: Call, response: Response) {
                if (cont.isActive) {
                    cont.resume(response)
                } else {
                    response.close()
                }
            }
        },
    )
}

internal object TronAddressCodec {
    private const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    fun base58ToHex(addr: String): String {
        val raw = base58Decode(addr)
        require(raw.size == 25) { "TRON 地址长度错误" }
        val payload = raw.copyOfRange(0, 21)
        val sum = doubleSha256(payload).copyOfRange(0, 4)
        for (i in 0 until 4) {
            require(sum[i] == raw[21 + i]) { "TRON 地址校验和错误" }
        }
        require(payload[0] == 0x41.toByte()) { "TRON 地址需以 T 开头" }
        return payload.joinToString("") { "%02x".format(it) }
    }

    fun hexToBase58OrRaw(hex: String): String {
        val clean = hex.removePrefix("0x").removePrefix("0X")
        if (clean.length != 42) return hex
        val payload = runCatching {
            ByteArray(21) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        }.getOrNull() ?: return hex
        val sum = doubleSha256(payload).copyOfRange(0, 4)
        return base58Encode(payload + sum)
    }

    private fun doubleSha256(data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        return md.digest(md.digest(data))
    }

    private fun base58Encode(bytes: ByteArray): String {
        var n = BigInteger(1, bytes)
        val sb = StringBuilder()
        val base = BigInteger.valueOf(58L)
        while (n > BigInteger.ZERO) {
            val (q, r) = n.divideAndRemainder(base)
            sb.append(ALPHABET[r.toInt()])
            n = q
        }
        for (b in bytes) {
            if (b.toInt() != 0) break
            sb.append('1')
        }
        return sb.reverse().toString()
    }

    private fun base58Decode(str: String): ByteArray {
        var n = BigInteger.ZERO
        val base = BigInteger.valueOf(58L)
        for (ch in str) {
            val idx = ALPHABET.indexOf(ch)
            require(idx >= 0) { "Base58 字符无效" }
            n = n.multiply(base).add(BigInteger.valueOf(idx.toLong()))
        }
        val raw = if (n == BigInteger.ZERO) ByteArray(0) else n.toByteArray().let {
            if (it.isNotEmpty() && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it
        }
        var leadingOnes = 0
        for (ch in str) {
            if (ch != '1') break
            leadingOnes++
        }
        return ByteArray(leadingOnes) + raw
    }
}
