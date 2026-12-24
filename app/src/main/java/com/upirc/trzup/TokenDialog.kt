package com.upirc.trzup

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.Alignment
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

@Composable
fun TokenDialog(store: TokenStore, onClose: () -> Unit) {
    var token by remember { mutableStateOf(store.load()) }
    var removing by remember { mutableStateOf(false) }
    if (removing) ConfirmDialog(
        stringResource(R.string.delete_token), stringResource(R.string.delete),
        onConfirm = { store.save(""); onClose() }, onClose = { removing = false }
    )
    Dialog(onDismissRequest = onClose) {
        TrzPanel {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.token), style = MaterialTheme.typography.titleLarge)
                CompactInput(stringResource(R.string.token), token, PasswordVisualTransformation()) { token = it }
                Text(
                    stringResource(R.string.token_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
                    TextButton(onClick = onClose) { Text(stringResource(R.string.close)) }
                    Button(onClick = {
                        if (token.isBlank() && store.load().isNotEmpty()) removing = true
                        else { store.save(token); onClose() }
                    }) { Text(stringResource(R.string.save)) }
                }
            }
        }
    }
}
