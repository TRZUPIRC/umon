package com.upirc.trzup

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import java.text.DateFormat
import java.util.Date

@Composable
fun HistoryPanel(history: History, onRestore: (String) -> Unit, onClose: () -> Unit) {
    val snapshots = remember { history.list() }
    BackHandler { onClose() }
    LazyColumn(Modifier.fillMaxSize().padding(horizontal = 12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item { TextButton(onClick = onClose) { Text(stringResource(R.string.close)) } }
        item { Text(stringResource(if (snapshots.isEmpty()) R.string.no_history else R.string.restore_hint)) }
        items(snapshots) { snapshot ->
            OutlinedCard(Modifier.fillMaxWidth().clickable { onRestore(snapshot.text) }) {
                Text(DateFormat.getDateTimeInstance().format(Date(snapshot.time)), Modifier.padding(8.dp))
                Text(snapshot.text, Modifier.padding(8.dp), maxLines = 4, fontFamily = FontFamily.Monospace)
            }
        }
    }
}
