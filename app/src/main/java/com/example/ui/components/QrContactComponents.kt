package com.example.ui.components

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.LocalIdentityEntity
import com.example.p2p.QrContactCodec
import com.example.ui.theme.MeshEmerald
import com.example.ui.theme.ObsidianSurfaceHigh
import com.example.ui.theme.QuantumCyan
import com.example.ui.theme.TorViolet

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MyQrCardSheet(
    identity: LocalIdentityEntity,
    lanIp: String,
    listenPort: Int,
    publicIp: String?,
    publicPort: Int,
    realOnionAddress: String?,
    defaultParanoid: Boolean,
    bundleSig: String = "",
    onDismiss: () -> Unit,
    onOpenScanner: () -> Unit,
    onCopied: (String) -> Unit
) {
    @Suppress("DEPRECATION")
    val clipboard = LocalClipboardManager.current
    var shareParanoidQr by remember(defaultParanoid) { mutableStateOf(defaultParanoid) }

    val qrUri = remember(identity, lanIp, listenPort, publicIp, publicPort, realOnionAddress, shareParanoidQr) {
        QrContactCodec.buildContactUri(
            identity = identity,
            lanIp = lanIp,
            listenPort = listenPort,
            realOnionAddress = realOnionAddress,
            paranoidQr = shareParanoidQr,
            publicIp = publicIp,
            publicPort = publicPort,
            bundleSig = bundleSig
        )
    }

    val qrBitmap = remember(qrUri) {
        QrContactCodec.generateQrBitmap(qrUri, sizePx = 640).asImageBitmap()
    }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "AetherMesh Contact QR",
                style = MaterialTheme.typography.titleLarge
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = !shareParanoidQr,
                    onClick = { shareParanoidQr = false },
                    label = { Text("Normal (Global P2P)") },
                    leadingIcon = { Icon(Icons.Filled.Shield, null, Modifier.size(16.dp)) },
                    modifier = Modifier.testTag("qr_mode_normal_chip")
                )
                FilterChip(
                    selected = shareParanoidQr,
                    onClick = { shareParanoidQr = true },
                    label = { Text("Paranoid (Onion Only)") },
                    leadingIcon = { Icon(Icons.Filled.VisibilityOff, null, Modifier.size(16.dp)) },
                    modifier = Modifier.testTag("qr_mode_paranoid_chip")
                )
            }

            Surface(
                shape = RoundedCornerShape(20.dp),
                color = Color.White,
                shadowElevation = 6.dp
            ) {
                Box(
                    modifier = Modifier
                        .padding(14.dp)
                        .size(220.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        bitmap = qrBitmap,
                        contentDescription = "Scannable peer QR contact card",
                        modifier = Modifier.size(220.dp)
                    )
                }
            }

            StatusPill(
                label = when {
                    shareParanoidQr -> "IP STRIPPED • TOR ONION v3 ONLY"
                    !publicIp.isNullOrBlank() && publicPort > 0 -> "GLOBAL $publicIp:$publicPort + LAN $lanIp:$listenPort"
                    else -> "DIRECT LAN $lanIp:$listenPort + ONION"
                },
                color = if (shareParanoidQr) TorViolet else MeshEmerald
            )

            Surface(
                color = ObsidianSurfaceHigh,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = qrUri,
                    style = MaterialTheme.typography.labelSmall,
                    color = QuantumCyan,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(10.dp)
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(qrUri))
                        onCopied("Copied ${if (shareParanoidQr) "Paranoid Onion" else "Global P2P"} QR URI")
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Copy URI")
                }
                Button(
                    onClick = {
                        onDismiss()
                        onOpenScanner()
                    },
                    modifier = Modifier
                        .weight(1f)
                        .testTag("qr_sheet_scan_button")
                ) {
                    Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Scan Peer")
                }
            }
            Spacer(Modifier.height(14.dp))
        }
    }
}
