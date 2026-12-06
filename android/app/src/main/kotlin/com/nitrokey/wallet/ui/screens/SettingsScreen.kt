package com.nitrokey.wallet.ui.screens

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy
import com.nitrokey.wallet.ui.WalletUiState
import com.nitrokey.wallet.ui.components.copyToClipboard

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    uiState: WalletUiState,
    onSaveConfig: (ethUrl: String, bscUrl: String, tronUrl: String, tronApiKey: String) -> Unit,
    onRestoreDefaults: () -> Unit,
    onClearMessages: () -> Unit,
    onTestHsm: () -> Unit,
    onCancelHsmTest: () -> Unit,
    onDismissDiagnostics: () -> Unit,
) {
    val context = LocalContext.current
    val cfg = uiState.networkConfig

    var ethUrl by remember(cfg.ethRpcUrl) { mutableStateOf(cfg.ethRpcUrl) }
    var bscUrl by remember(cfg.bscRpcUrl) { mutableStateOf(cfg.bscRpcUrl) }
    var tronUrl by remember(cfg.tronRpcUrl) { mutableStateOf(cfg.tronRpcUrl) }
    var tronApiKey by remember(cfg.tronGridApiKey) { mutableStateOf(cfg.tronGridApiKey.orEmpty()) }

    val diagResult = uiState.diagnosticsResult
    val diagError = uiState.diagnosticsError
    if (diagResult != null || !diagError.isNullOrBlank()) {
        AlertDialog(
            onDismissRequest = onDismissDiagnostics,
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text("HSM 硬件连接诊断") },
            text = {
                val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
                SideEffect { dialogWindow?.decorView?.filterTouchesWhenObscured = true }
                if (diagResult != null) {
                    Text(
                        text = diagResult.toRedactedReport(),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else {
                    Text(
                        text = diagError.orEmpty(),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            },
            confirmButton = {
                if (diagResult != null) {
                    Button(
                        onClick = {
                            copyToClipboard(
                                context,
                                "Nitrokey HSM 2 脱敏诊断",
                                diagResult.toRedactedReport(),
                                sensitive = false,
                            )
                            Toast.makeText(context, "脱敏诊断已复制", Toast.LENGTH_SHORT).show()
                        },
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null)
                        Spacer(Modifier.padding(4.dp))
                        Text("复制诊断")
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissDiagnostics) {
                    Text("关闭")
                }
            },
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(title = { Text("设置与安全") })
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                "自定义 HTTPS RPC 节点",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )

            OutlinedTextField(
                value = ethUrl,
                onValueChange = {
                    ethUrl = it
                    onClearMessages()
                },
                singleLine = true,
                enabled = !uiState.settingsSaving,
                label = { Text("Ethereum HTTPS RPC (chainId 0x1)") },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = bscUrl,
                onValueChange = {
                    bscUrl = it
                    onClearMessages()
                },
                singleLine = true,
                enabled = !uiState.settingsSaving,
                label = { Text("BSC HTTPS RPC (chainId 0x38)") },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = tronUrl,
                onValueChange = {
                    tronUrl = it
                    onClearMessages()
                },
                singleLine = true,
                enabled = !uiState.settingsSaving,
                label = { Text("TRON HTTPS 节点 (TronGrid)") },
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                value = tronApiKey,
                onValueChange = {
                    tronApiKey = it
                    onClearMessages()
                },
                singleLine = true,
                enabled = !uiState.settingsSaving,
                label = { Text("TronGrid API Key（可选，缓解 429 限流）") },
                supportingText = {
                    Text("仅保存在已排除系统备份的本机私有偏好中，且全局禁用 HTTP 重定向以防止泄漏")
                },
                modifier = Modifier.fillMaxWidth(),
            )

            if (!uiState.settingsError.isNullOrBlank()) {
                Text(
                    text = uiState.settingsError,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (!uiState.settingsMessage.isNullOrBlank()) {
                Text(
                    text = uiState.settingsMessage,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.bodySmall,
                )
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                OutlinedButton(
                    onClick = onRestoreDefaults,
                    enabled = !uiState.settingsSaving,
                    modifier = Modifier.weight(1f),
                ) {
                    Text("恢复默认节点")
                }
                Button(
                    onClick = { onSaveConfig(ethUrl, bscUrl, tronUrl, tronApiKey) },
                    enabled = !uiState.settingsSaving,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(if (uiState.settingsSaving) "校验链 ID 中…" else "校验并保存")
                }
            }

            Text(
                "硬件连接诊断（免 PIN 只读）",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )

            if (uiState.diagnosticsBusy) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    CircularProgressIndicator(modifier = Modifier.height(18.dp), strokeWidth = 2.dp)
                    Text("正在探测 Nitrokey HSM 2…", style = MaterialTheme.typography.bodySmall)
                }
                OutlinedButton(onClick = onCancelHsmTest, modifier = Modifier.fillMaxWidth()) {
                    Text("取消测试")
                }
            } else {
                OutlinedButton(onClick = onTestHsm, modifier = Modifier.fillMaxWidth()) {
                    Icon(Icons.Default.Usb, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("测试 HSM 连接")
                }
            }

            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        "安全与威胁模型披露",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        "1. 私钥隔离：私钥永不离开 Nitrokey HSM 2 芯片；手机仅保存公钥派生地址与本地备注名，绝不存储 PIN 或 CKA_LABEL。\n" +
                            "2. 无屏硬件盲签边界：Nitrokey HSM 2 没有独立屏幕与物理确认按键。若手机系统已被恶意控制，攻击者仍可能篡改界面展示内容诱骗盲签或在插卡期间截获输入期 PIN。\n" +
                            "3. 临时内存边界：跨 UniFFI 传输 PIN/Label 时会在 RustBuffer 与 ART 堆短暂驻留并在调用结束立即覆写清零；在 GrapheneOS 上由 hardened_malloc 在释放时进一步置零。\n" +
                            "4. 防锁卡不变量：绝不自动重试 PIN 校验，剩余 1 次机会时先断电清零并要求勾选确认及重新输入 PIN。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}
