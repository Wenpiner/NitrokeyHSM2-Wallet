package com.nitrokey.wallet.ui.components

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.view.View
import android.view.inputmethod.EditorInfo
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.compose.ui.window.SecureFlagPolicy

/**
 * Pure Kotlin helpers for credential buffer extraction/zeroization and CKA_ID dual-format preview.
 */
object SecureInputHelpers {
    const val MAX_KEY_ID = 254

    /**
     * Encodes [chars] to UTF-8 [ByteArray] and unconditionally zeroes [chars] in `finally`.
     */
    fun extractUtf8AndZeroSource(chars: CharArray): ByteArray {
        return try {
            String(chars).toByteArray(Charsets.UTF_8)
        } finally {
            chars.fill('\u0000')
        }
    }

    /**
     * Parses decimal or `0x` hex `CKA_ID` (0..254) for live dual-format preview `"20 (0x14)"`.
     */
    fun formatKeyIdPreview(raw: String): Result<String> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return Result.success("十进制，或 0x 开头的十六进制（0–254）")
        }
        val parsed = when {
            trimmed.startsWith("0x", ignoreCase = true) -> {
                val hex = trimmed.substring(2)
                if (hex.isEmpty() || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                    return Result.failure(IllegalArgumentException("CKA_ID 十六进制格式无效"))
                }
                hex.toIntOrNull(16)
            }
            trimmed.all { it in '0'..'9' } -> trimmed.toIntOrNull(10)
            else -> return Result.failure(IllegalArgumentException("CKA_ID 格式无效，请输入 0–$MAX_KEY_ID 整数"))
        } ?: return Result.failure(IllegalArgumentException("CKA_ID 超出范围 (0–$MAX_KEY_ID)"))

        if (parsed !in 0..MAX_KEY_ID) {
            return Result.failure(IllegalArgumentException("CKA_ID 超出范围 (0–$MAX_KEY_ID)"))
        }
        return Result.success("= %d (0x%02X)".format(parsed, parsed))
    }

    fun formatDualKeyId(keyId: Int): String = "%d (0x%02X)".format(keyId, keyId)
}

fun copyToClipboard(
    context: Context,
    label: String,
    text: String,
    sensitive: Boolean = false,
) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, text)
    if (sensitive && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    cm.setPrimaryClip(clip)
}

/**
 * Standard Android Compose privacy password field configured with:
 * - `KeyboardType.Password`, autocorrect disabled
 * - `EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING`
 * - Android Autofill disabled (`IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`)
 * - Press-and-hold reveal toggle (never stays persistently uncovered)
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun SecurePrivacyInputField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String = "",
    enabled: Boolean = true,
    imeAction: ImeAction = ImeAction.Next,
) {
    var revealed by remember { mutableStateOf(false) }
    val hostView = LocalView.current
    SideEffect {
        hostView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    }

    InterceptPlatformTextInput(
        interceptor = { request, nextHandler ->
            val wrappedRequest = PlatformTextInputMethodRequest { outAttrs ->
                val ic = request.createInputConnection(outAttrs)
                outAttrs.imeOptions = outAttrs.imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                ic
            }
            nextHandler.startInputMethod(wrappedRequest)
        },
    ) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            enabled = enabled,
            singleLine = true,
            label = { Text(label) },
            placeholder = if (placeholder.isNotEmpty()) ({ Text(placeholder) }) else null,
            visualTransformation = if (revealed) VisualTransformation.None else PasswordVisualTransformation(),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Password,
                autoCorrectEnabled = false,
                imeAction = imeAction,
            ),
            trailingIcon = {
                Box(
                    modifier = Modifier
                        .padding(horizontal = 8.dp, vertical = 4.dp)
                        .pointerInput(Unit) {
                            detectTapGestures(
                                onPress = {
                                    revealed = true
                                    try {
                                        awaitRelease()
                                    } finally {
                                        revealed = false
                                    }
                                },
                            )
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = if (revealed) Icons.Default.Visibility else Icons.Default.VisibilityOff,
                        contentDescription = "按住核对明文",
                    )
                }
            },
            supportingText = {
                Text("按住右侧图标可临时明文核对，不会保存至本地或输入法词库")
            },
            modifier = modifier.fillMaxWidth(),
        )
    }
}

@Composable
fun DualFormatKeyIdField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val preview = remember(value) { SecureInputHelpers.formatKeyIdPreview(value) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        enabled = enabled,
        singleLine = true,
        label = { Text("CKA_ID (密钥索引)") },
        placeholder = { Text("例如 20 或 0x14") },
        isError = value.isNotBlank() && preview.isFailure,
        supportingText = {
            val text = preview.getOrElse { it.message ?: "CKA_ID 格式无效" }
            Text(
                text = text,
                fontFamily = FontFamily.Monospace,
                color = if (value.isNotBlank() && preview.isFailure) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        },
        modifier = modifier.fillMaxWidth(),
    )
}

/**
 * Red high-risk confirmation dialog shown when `pin_retries_remaining == 1`.
 * Enforces `SecureFlagPolicy.SecureOn` and `filterTouchesWhenObscured = true` on the dialog window,
 * requires explicit checkbox confirmation + freshly re-entered PIN & CKA_LABEL.
 */
@Composable
fun FinalTryPinAlertDialog(
    label: String,
    pin: String,
    acknowledged: Boolean,
    busy: Boolean,
    errorMessage: String?,
    onLabelChange: (String) -> Unit,
    onPinChange: (String) -> Unit,
    onAckChange: (Boolean) -> Unit,
    onConfirmSubmit: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        properties = DialogProperties(
            securePolicy = SecureFlagPolicy.SecureOn,
            dismissOnBackPress = !busy,
            dismissOnClickOutside = false,
        ),
        icon = {
            Icon(
                imageVector = Icons.Default.Warning,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
            )
        },
        title = {
            Text(
                text = "高危警告：仅剩最后 1 次 PIN 机会",
                color = MaterialTheme.colorScheme.error,
                fontWeight = FontWeight.Bold,
            )
        },
        text = {
            val dialogWindow = (LocalView.current.parent as? DialogWindowProvider)?.window
            SideEffect {
                dialogWindow?.decorView?.filterTouchesWhenObscured = true
            }
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "硬件已先安全断电并清空先前输入缓冲。若本次再次输错 PIN，Nitrokey HSM 2 将被永久锁定（需回桌面端使用 sc-hsm-tool 与 SO-PIN 解锁）。",
                    style = MaterialTheme.typography.bodySmall,
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Checkbox(
                        checked = acknowledged,
                        onCheckedChange = onAckChange,
                        enabled = !busy,
                    )
                    Text(
                        text = "我已确认风险，将重新核对并输入正确 PIN",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                    )
                }
                SecurePrivacyInputField(
                    value = label,
                    onValueChange = onLabelChange,
                    label = "重新输入 CKA_LABEL",
                    enabled = !busy,
                )
                SecurePrivacyInputField(
                    value = pin,
                    onValueChange = onPinChange,
                    label = "重新输入 User PIN",
                    enabled = !busy,
                    imeAction = ImeAction.Done,
                )
                if (!errorMessage.isNullOrBlank()) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = errorMessage,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirmSubmit,
                enabled = !busy && acknowledged && label.isNotBlank() && pin.isNotEmpty(),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
            ) {
                Text(if (busy) "校验中…" else "确认最后一次提交")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) {
                Text("取消并放弃")
            }
        },
    )
}
