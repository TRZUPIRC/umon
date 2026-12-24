package com.upirc.trzup

import android.webkit.RenderProcessGoneDetail
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import android.view.ViewGroup
import androidx.compose.ui.draw.clipToBounds
import android.net.Uri
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

fun isHtml(path: String) = path.substringAfterLast('.').lowercase() in setOf("html", "htm")

/** Skrip halaman bisa berasal dari AI: tanpa jembatan ke aplikasi, tanpa akses file, tanpa pindah halaman. */
@Composable
fun HtmlPreview(html: String, path: String, modifier: Modifier = Modifier.fillMaxSize()) {
    val assets = LocalPreviewAssets.current
    val host = assets?.host ?: PREVIEW_HOST
    val base = "https://$host/" + Uri.encode(path, "/")
    var dead by remember { mutableStateOf(false) }
    if (dead) {
        Text(stringResource(R.string.preview_crashed), modifier)
        return
    }
    AndroidView(
        modifier = modifier.clipToBounds(),
        factory = { context ->
            WebView(context).apply {
                layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
                settings.javaScriptEnabled = true
                settings.domStorageEnabled = true
                settings.allowFileAccess = false
                settings.allowContentAccess = false
                settings.cacheMode = WebSettings.LOAD_NO_CACHE
                webViewClient = object : WebViewClient() {
                    // Tanpa ini, halaman yang terlalu berat ikut menutup seluruh aplikasi.
                    override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                        dead = true
                        return true
                    }
                    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) = true
                    override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest) =
                        if (request.url.host == host) assets?.open(request.url.path.orEmpty().removePrefix("/")) else null
                }
            }
        },
        update = {
            if (it.tag != html) {
                it.tag = html
                it.loadDataWithBaseURL(base, html, "text/html", "UTF-8", null)
            }
        },
        onRelease = { it.destroy() }
    )
}

@Composable
fun PreviewDialog(path: String, html: String, onClose: () -> Unit) {
    Dialog(onDismissRequest = onClose, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Surface(Modifier.fillMaxSize().padding(12.dp)) {
            Column {
                TextButton(onClick = onClose) { Text(stringResource(R.string.close) + " · " + path) }
                HtmlPreview(html, path, Modifier.fillMaxWidth().weight(1f))
            }
        }
    }
}
