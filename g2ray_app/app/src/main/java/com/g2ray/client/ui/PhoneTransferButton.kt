package com.g2ray.client.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Phonelink
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import com.g2ray.client.data.PhoneTransfer
import com.g2ray.client.data.PortableSetup
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun PhoneTransferButton(vm: G2RayViewModel, exporting: Boolean) {
    var open by remember { mutableStateOf(false) }
    OutlinedButton(onClick = { open = true }) {
        Icon(Icons.Default.Phonelink, contentDescription = null)
        Spacer(Modifier.width(8.dp))
        Text(if (exporting) "Transfer to another phone" else "Restore from another phone")
    }
    if (open) TransferDialog(vm, exporting) { open = false }
}

@Composable
private fun TransferDialog(vm: G2RayViewModel, exporting: Boolean, close: () -> Unit) {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    // No saveable state, clipboard or external intents containing the transfer key.
    var code by remember { mutableStateOf("") }
    var file by remember { mutableStateOf<Uri?>(null) }
    var preview by remember { mutableStateOf<PortableSetup?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val save = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            try {
                code = withContext(Dispatchers.IO) {
                    require(uri.scheme == "content")
                    val setup = vm.repository.transferSnapshot()
                    requireNotNull(resolver.openOutputStream(uri, "wt")).use { PhoneTransfer.write(setup, it) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                error = "Backup failed. Check saved profiles and storage, then save a new file."
            } finally {
                busy = false
            }
        }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            file = uri
            error = null
        }
    }
    val scan = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let {
            if (it.length in 32..64 && it.matches(Regex("[A-Za-z2-9-]+"))) {
                code = it
                error = null
            } else error = "Not a transfer code."
        }
    }

    fun review(uri: Uri) {
        busy = true
        error = null
        val key = code
        scope.launch {
            try {
                preview = withContext(Dispatchers.IO) {
                    require(uri.scheme == "content")
                    requireNotNull(resolver.openInputStream(uri)).use { PhoneTransfer.read(it, key) }
                }
                code = ""
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                error = "Could not open backup. Check the file and transfer code. Nothing was imported."
            } finally {
                busy = false
            }
        }
    }

    val setup = preview
    val saved = exporting && code.isNotEmpty()
    AlertDialog(
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        onDismissRequest = { if (!busy && !saved) close() },
        title = { Text(when {
            saved -> "Transfer code"
            exporting -> "Transfer phone setup"
            setup != null -> "Review setup"
            else -> "Restore phone setup"
        }) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                when {
                    saved -> {
                        Text("File saved. On the new phone, open the backup and scan this code. Keep them separate. This code disappears when you close.")
                        val qr = remember(code) { encodeConfigQr(code, 384).asImageBitmap() }
                        Image(qr, contentDescription = "Transfer code QR", modifier = Modifier
                            .align(Alignment.CenterHorizontally).size(188.dp))
                        Text(code.split("-").chunked(4).joinToString("\n") { it.joinToString("-") },
                            fontFamily = FontFamily.Monospace, modifier = Modifier.align(Alignment.CenterHorizontally))
                    }
                    exporting -> Text("The encrypted file includes all accounts, VPN profiles, GitHub tokens, pairing keys and routing. Anyone with the file and its code can use your credentials. Save it privately and send only the file to your new phone.")
                    setup != null -> {
                        val policy = setup.settings.routingPolicy
                        Text("${setup.accounts.size} accounts, ${setup.profiles.size} configs, ${setup.keys.size} API keys, ${setup.bindings.size} sync pairings.")
                        Text("Routing: ${policy.activeRules.size} active rules, ${policy.bypassDomains.size} bypass domains, ${policy.excludedPackages.size} excluded apps. Iran bypass: ${if (policy.bypassIranianDomains) "on" else "off"}.")
                        Text("Only restore a file you created. Includes saved credentials and sync settings. Review bypass rules before connecting.")
                    }
                    else -> {
                        Text("Choose your .g2raybackup file. Restore requires an empty app with default settings.")
                        OutlinedButton(enabled = !busy, onClick = {
                            try { pick.launch(arrayOf("*/*")) }
                            catch (_: Exception) { error = "File picker unavailable." }
                        }) { Text(if (file == null) "Choose file" else "File selected · Change") }
                        OutlinedTextField(value = code, onValueChange = { if (it.length <= 64) code = it },
                            enabled = !busy, singleLine = true, label = { Text("Transfer code") },
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            trailingIcon = {
                                IconButton(enabled = !busy, onClick = {
                                    try {
                                        scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                            .setPrompt("Scan transfer code").setBeepEnabled(false).setOrientationLocked(false))
                                    } catch (_: Exception) { error = "Scanner unavailable. Enter the code manually." }
                                }) { Icon(Icons.Default.QrCodeScanner, "Scan transfer code") }
                            })
                    }
                }
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        dismissButton = { if (!saved) TextButton(enabled = !busy, onClick = close) { Text("Cancel") } },
        confirmButton = {
            when {
                saved -> Button(onClick = close) { Text("Done") }
                exporting -> Button(enabled = !busy, onClick = {
                    error = null
                    try { save.launch("G2Ray-${System.currentTimeMillis()}.g2raybackup") }
                    catch (_: Exception) { error = "File picker unavailable." }
                }) { Text("Save encrypted file") }
                setup != null -> Button(enabled = !busy, onClick = {
                    busy = true
                    vm.restorePhoneSetup(setup) { success ->
                        busy = false
                        if (success) close() else error = "Restore failed. Check that VPN is stopped and this app is empty with default settings."
                    }
                }) { Text("Restore") }
                else -> Button(enabled = file != null && code.isNotBlank() && !busy,
                    onClick = { file?.let(::review) }) { Text("Review") }
            }
        }
    )
}
