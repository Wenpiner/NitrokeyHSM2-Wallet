package com.nitrokey.wallet.ui.screens

import android.graphics.Bitmap
import android.graphics.Color
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Send
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.nitrokey.wallet.data.TxDirection
import com.nitrokey.wallet.data.TxRecord
import com.nitrokey.wallet.data.WalletChain
import com.nitrokey.wallet.ui.AsyncLoadState
import com.nitrokey.wallet.ui.WalletUiState
import com.nitrokey.wallet.ui.WalletViewModel
import com.nitrokey.wallet.ui.components.SecureInputHelpers
import com.nitrokey.wallet.ui.components.copyToClipboard
import com.nitrokey.wallet.ui.theme.safeScaffoldContentWindowInsets
import com.nitrokey.wallet.ui.theme.safeTopAppBarWindowInsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccountDetailScreen(
    keyId: Int,
    uiState: WalletUiState,
    onSelectChain: (WalletChain) -> Unit,
    onRefresh: () -> Unit,
    onRename: (String, () -> Unit) -> Unit,
    onRemoveLocalAccount: () -> Unit,
    onStartTransfer: (WalletChain) -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val account = uiState.wallet?.accounts?.firstOrNull { it.keyId == keyId }

    var showRenameDialog by remember { mutableStateOf(false) }
    var renameDraft by remember(account?.accountName) { mutableStateOf(account?.accountName.orEmpty()) }
    var showRemoveDialog by remember { mutableStateOf(false) }
    var showQrDialog by remember { mutableStateOf(false) }

    LaunchedEffect(keyId, uiState.selectedChain) {
        if (account != null) {
            onRefresh()
        }
    }

    if (account == null) {
        Scaffold(
            contentWindowInsets = safeScaffoldContentWindowInsets(),
            topBar = {
                TopAppBar(
                    windowInsets = safeTopAppBarWindowInsets(),
                    title = { Text("账户不存在") },
                    navigationIcon = {
                        IconButton(onClick = onBack) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                        }
                    },
                )
            },
        ) { padding ->
            Column(modifier = Modifier.padding(padding).padding(16.dp)) {
                Text("未找到该本地缓存账户。")
            }
        }
        return
    }

    val chain = uiState.selectedChain
    val address = account.addressFor(chain)
    val key = WalletViewModel.cacheKey(chain, address)
    val ovState = uiState.overviews[key] ?: AsyncLoadState.Idle
    val txState = uiState.txHistories[key] ?: AsyncLoadState.Idle

    if (showRenameDialog) {
        AlertDialog(
            onDismissRequest = { if (!uiState.accountEditBusy) showRenameDialog = false },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("修改本地账户备注名") },
            text = {
                val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
                SideEffect { dialogWindow?.decorView?.filterTouchesWhenObscured = true }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "仅保存在本机展示，请勿填写 HSM 密钥标签（CKA_LABEL）。重新导入同一 CKA_ID 不会覆盖此处备注。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = renameDraft,
                        onValueChange = { renameDraft = it },
                        singleLine = true,
                        label = { Text("账户备注名") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (!uiState.accountEditError.isNullOrBlank()) {
                        Text(
                            text = uiState.accountEditError,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = { onRename(renameDraft) { showRenameDialog = false } },
                    enabled = !uiState.accountEditBusy && renameDraft.trim().isNotEmpty(),
                ) {
                    Text("保存")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRenameDialog = false }, enabled = !uiState.accountEditBusy) {
                    Text("取消")
                }
            },
        )
    }

    if (showRemoveDialog) {
        AlertDialog(
            onDismissRequest = { if (!uiState.accountEditBusy) showRemoveDialog = false },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("从本机缓存移除账户") },
            text = {
                val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
                SideEffect { dialogWindow?.decorView?.filterTouchesWhenObscured = true }
                Text(
                    "此操作仅删除本机缓存中的「${account.accountName}」（CKA_ID ${SecureInputHelpers.formatDualKeyId(account.keyId)}），不会修改或删除 Nitrokey HSM 2 芯片内的任何密钥，后续可随时插卡重新导入。",
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRemoveDialog = false
                        onRemoveLocalAccount()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                ) {
                    Text("确认仅删本机缓存")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRemoveDialog = false }) {
                    Text("取消")
                }
            },
        )
    }

    if (showQrDialog) {
        val qrBitmap = remember(address) { generateQrBitmap(address) }
        AlertDialog(
            onDismissRequest = { showQrDialog = false },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("${chain.displayName} 收款地址") },
            text = {
                val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
                SideEffect { dialogWindow?.decorView?.filterTouchesWhenObscured = true }
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (qrBitmap != null) {
                        Image(
                            bitmap = qrBitmap.asImageBitmap(),
                            contentDescription = "收款地址二维码",
                            modifier = Modifier.size(220.dp),
                        )
                    }
                    Text(
                        text = address,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "提示：地址来自本机缓存，大额收款前建议独立核验。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        copyToClipboard(context, "${chain.name} 收款地址", address, sensitive = false)
                        Toast.makeText(context, "收款地址已复制", Toast.LENGTH_SHORT).show()
                    },
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("复制地址")
                }
            },
            dismissButton = {
                TextButton(onClick = { showQrDialog = false }) {
                    Text("关闭")
                }
            },
        )
    }

    Scaffold(
        contentWindowInsets = safeScaffoldContentWindowInsets(),
        topBar = {
            TopAppBar(
                windowInsets = safeTopAppBarWindowInsets(),
                title = {
                    Column {
                        Text(account.accountName, fontWeight = FontWeight.SemiBold)
                        Text(
                            "CKA_ID ${SecureInputHelpers.formatDualKeyId(account.keyId)}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    IconButton(onClick = {
                        renameDraft = account.accountName
                        showRenameDialog = true
                    }) {
                        Icon(Icons.Default.Edit, contentDescription = "修改备注名")
                    }
                    IconButton(onClick = { showRemoveDialog = true }) {
                        Icon(Icons.Default.Delete, contentDescription = "移除本地缓存")
                    }
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Default.Refresh, contentDescription = "刷新")
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    WalletChain.entries.forEach { c ->
                        FilterChip(
                            selected = c == chain,
                            onClick = { onSelectChain(c) },
                            label = { Text(c.name) },
                        )
                    }
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(chain.displayName, style = MaterialTheme.typography.labelLarge)
                        Text(
                            text = address,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )

                        when (ovState) {
                            AsyncLoadState.Idle, AsyncLoadState.Loading -> {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                    Spacer(Modifier.padding(6.dp))
                                    Text("查询资产余额中…", style = MaterialTheme.typography.bodySmall)
                                }
                            }
                            is AsyncLoadState.Success -> {
                                val data = ovState.data
                                Text(
                                    text = "${WalletViewModel.formatUnits(data.nativeRaw, data.nativeDecimals, 6)} ${data.nativeSymbol}",
                                    style = MaterialTheme.typography.headlineSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "${WalletViewModel.formatUnits(data.usdtRaw, data.usdtDecimals, 2)} USDT (${chain.tokenStandard})",
                                    style = MaterialTheme.typography.titleMedium,
                                )
                                data.tronOverview?.let { tron ->
                                    Text(
                                        text = "能量可用 ${tron.energyAvail} / ${tron.energyLimit} · 带宽可用 ${tron.netAvail} / ${tron.netLimit}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            is AsyncLoadState.Error -> {
                                Text(
                                    text = ovState.message,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                        }

                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            OutlinedButton(
                                onClick = { showQrDialog = true },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Default.QrCode2, contentDescription = null)
                                Spacer(Modifier.padding(4.dp))
                                Text("收款码")
                            }
                            Button(
                                onClick = { onStartTransfer(chain) },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(Icons.Default.Send, contentDescription = null)
                                Spacer(Modifier.padding(4.dp))
                                Text("发起转账")
                            }
                        }
                    }
                }
            }

            item {
                Text(
                    "最近交易记录",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            when (txState) {
                AsyncLoadState.Idle, AsyncLoadState.Loading -> {
                    item {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.padding(6.dp))
                            Text("加载链上交易历史中…", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                is AsyncLoadState.Error -> {
                    item {
                        Text(
                            text = txState.message,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                is AsyncLoadState.Success -> {
                    if (txState.partial) {
                        item {
                            Card(
                                colors = CardDefaults.cardColors(
                                    containerColor = MaterialTheme.colorScheme.errorContainer,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "部分历史接口查询失败，当前仅展示可用数据源的结果。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                    }
                    if (txState.data.isEmpty()) {
                        item {
                            Text(
                                "暂无近期交易记录",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    } else {
                        items(txState.data) { record ->
                            TxRecordCard(record)
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun TxRecordCard(record: TxRecord) {
    val dirLabel = when (record.direction) {
        TxDirection.IN -> "转入"
        TxDirection.OUT -> "转出"
        TxDirection.SELF -> "自转"
    }
    val fmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "$dirLabel · ${WalletViewModel.formatUnits(record.amountRaw, record.decimals, 6)} ${record.assetSymbol}",
                    fontWeight = FontWeight.SemiBold,
                    color = if (record.failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = if (record.failed) "失败" else "成功",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (record.failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                )
            }
            Text(
                text = "Tx: ${record.hash}",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (record.timestampMs > 0L) {
                Text(
                    text = fmt.format(Date(record.timestampMs)),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private fun generateQrBitmap(content: String, sizePx: Int = 512): Bitmap? {
    return runCatching {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bmp.setPixel(x, y, if (matrix.get(x, y)) Color.BLACK else Color.WHITE)
            }
        }
        bmp
    }.getOrNull()
}
