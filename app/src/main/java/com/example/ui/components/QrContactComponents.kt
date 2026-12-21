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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.LocalIdentityEntity
import com.example.p2p.QrContactCodec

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
    val scheme = MaterialTheme.colorScheme
    val copiedParanoid = stringResource(R.string.qr_copied_paranoid)
    val copiedGlobal = stringResource(R.string.qr_copied_global)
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
            // Identity header: who this QR belongs to, Signal/Jami style.
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                NodeAvatar(
                    title = identity.displayName,
                    accentHex = 0L,
                    size = 64.dp
                )
                Text(
                    text = identity.displayName,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (identity.username.isNotBlank()) {
                    Text(
                        text = "@" + identity.username,
                        style = MaterialTheme.typography.bodyMedium,
                        color = scheme.secondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Text(
                    text = stringResource(R.string.qr_title),
                    style = MaterialTheme.typography.labelMedium,
                    color = scheme.onSurfaceVariant
                )
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = !shareParanoidQr,
                    onClick = { shareParanoidQr = false },
                    label = { Text(stringResource(R.string.qr_mode_normal)) },
                    leadingIcon = { Icon(Icons.Filled.Shield, null, Modifier.size(16.dp)) },
                    modifier = Modifier.testTag("qr_mode_normal_chip")
                )
                FilterChip(
                    selected = shareParanoidQr,
                    onClick = { shareParanoidQr = true },
                    label = { Text(stringResource(R.string.qr_mode_paranoid)) },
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
                        contentDescription = stringResource(R.string.qr_card_desc),
                        modifier = Modifier.size(220.dp)
                    )
                }
            }

            StatusPill(
                label = when {
                    shareParanoidQr -> stringResource(R.string.qr_pill_paranoid)
                    !publicIp.isNullOrBlank() && publicPort > 0 -> stringResource(
                        R.string.qr_pill_global, publicIp, publicPort, lanIp, listenPort
                    )
                    else -> stringResource(R.string.qr_pill_lan, lanIp, listenPort)
                },
                color = if (shareParanoidQr) scheme.tertiary else scheme.secondary
            )

            Surface(
                color = scheme.surfaceContainerHigh,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = qrUri,
                    style = MaterialTheme.typography.labelSmall,
                    color = scheme.primary,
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
                        onCopied(if (shareParanoidQr) copiedParanoid else copiedGlobal)
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.qr_copy_uri))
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
                    Text(stringResource(R.string.qr_scan_peer))
                }
            }
            Spacer(Modifier.height(14.dp))
        }
    }
}
