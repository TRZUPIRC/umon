package com.upirc.trzup

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import android.webkit.WebResourceError
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.foundation.layout.heightIn
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.platform.LocalDensity
import android.webkit.RenderProcessGoneDetail
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import android.widget.FrameLayout
import android.webkit.ConsoleMessage
import android.webkit.WebChromeClient
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.draw.clipToBounds
import android.net.Uri
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

/** Halaman awal pratinjau statis: index.html terdekat ke akar, atau file HTML pertama. */
private fun entryPage(nodes: List<Node>): String? {
    val pages = nodes.filter { !it.isDir && isHtml(it.path) }.map { it.path }
    return pages.filter { it.substringAfterLast('/').startsWith("index.") }.minByOrNull { path -> path.count { it == '/' } }
        ?: pages.minOrNull()
}

fun hasPage(nodes: List<Node>) = nodes.any { !it.isDir && isHtml(it.path) }

private const val LOG_LIMIT = 100

/** Ukuran layar tiruan dalam piksel CSS, beserta tebal bingkainya. */
enum class Device(val label: Int, val width: Int, val height: Int, val bezel: Int, val corner: Int) {
    PHONE(R.string.device_phone, 390, 844, 7, 22),
    TABLET(R.string.device_tablet, 820, 1180, 7, 14),
    DESKTOP(R.string.device_desktop, 1280, 800, 4, 6)
}

@Composable
private fun DeviceIcon(device: Device, color: Color) {
    val name = stringResource(device.label)
    Canvas(Modifier.size(20.dp).semantics { contentDescription = name }) {
        val w = size.width
        val h = size.height
        val line = Stroke(w * 0.09f)
        val round = CornerRadius(w * 0.1f)
        when (device) {
            Device.PHONE -> drawRoundRect(color, Offset(w * 0.25f, h * 0.05f), Size(w * 0.5f, h * 0.9f), round, style = line)
            Device.TABLET -> drawRoundRect(color, Offset(w * 0.12f, h * 0.08f), Size(w * 0.76f, h * 0.84f), round, style = line)
            Device.DESKTOP -> {
                drawRoundRect(color, Offset(w * 0.05f, h * 0.12f), Size(w * 0.9f, h * 0.6f), round, style = line)
                drawLine(color, Offset(w * 0.5f, h * 0.72f), Offset(w * 0.5f, h * 0.9f), line.width)
                drawLine(color, Offset(w * 0.3f, h * 0.9f), Offset(w * 0.7f, h * 0.9f), line.width)
            }
        }
    }
}

@Composable
private fun ConsoleIcon(color: Color) {
    val name = stringResource(R.string.console_title)
    Canvas(Modifier.size(20.dp).semantics { contentDescription = name }) {
        val w = size.width
        val h = size.height
        val stroke = w * 0.09f
        drawRoundRect(color, Offset(w * 0.05f, h * 0.12f), Size(w * 0.9f, h * 0.76f), CornerRadius(w * 0.1f), style = Stroke(stroke))
        drawLine(color, Offset(w * 0.22f, h * 0.34f), Offset(w * 0.4f, h * 0.5f), stroke)
        drawLine(color, Offset(w * 0.4f, h * 0.5f), Offset(w * 0.22f, h * 0.66f), stroke)
        drawLine(color, Offset(w * 0.52f, h * 0.66f), Offset(w * 0.76f, h * 0.66f), stroke)
    }
}

/** Pilihan pratinjau; tombolnya ada di bar atas. */
object PreviewUi {
    var device by mutableStateOf(Device.PHONE)
    var console by mutableStateOf(false)
    var error by mutableStateOf(false)
}

@Composable
fun PreviewActions() {
    val colors = MaterialTheme.colorScheme
    IconButton(onClick = { PreviewUi.device = Device.entries[(PreviewUi.device.ordinal + 1) % Device.entries.size] }, modifier = Modifier.size(40.dp)) {
        DeviceIcon(PreviewUi.device, colors.primary)
    }
    IconButton(onClick = { PreviewUi.console = !PreviewUi.console }, modifier = Modifier.size(40.dp)) {
        ConsoleIcon(if (PreviewUi.error) colors.error else if (PreviewUi.console) colors.primary else colors.onSurfaceVariant)
    }
}

/** File repo ditambah draf, dijalankan di perangkat tanpa server. */
@Composable
fun PreviewScreen(repo: Repo, nodes: List<Node>, onFix: (String) -> Unit) {
    val context = LocalContext.current.applicationContext
    val entry = entryPage(nodes)
    val problems = remember(entry) { mutableStateListOf<String>() }
    val serverProject = hasServer(nodes)
    // Proyek tanpa HTML langsung ke mode server.
    var server by rememberSaveable { mutableStateOf(entry == null) }
    var serverUrl by remember { mutableStateOf("") }
    var reload by remember { mutableIntStateOf(0) }
    val logs = remember(entry) { mutableStateListOf<Pair<String, Boolean>>() } // pesan, apakah error
    val host = LocalPreviewAssets.current?.host ?: PREVIEW_HOST
    // Status console tidak boleh terbawa ke repo lain.
    DisposableEffect(repo.id) {
        onDispose {
            PreviewUi.console = false
            PreviewUi.error = false
        }
    }
    fun log(message: String, error: Boolean) {
        logs.add(message to error)
        if (error) PreviewUi.error = true
        if (logs.size > LOG_LIMIT) logs.removeAt(0)
        if (error && problems.size < 4 && message !in problems) problems.add(message)
    }
    fun clear() {
        logs.clear()
        PreviewUi.error = false
        problems.clear()
    }
    if (entry == null && !serverProject) {
        Text(stringResource(R.string.preview_none), Modifier.padding(16.dp))
        return
    }
    val useServer = serverProject && (server || entry == null)
    val url = if (useServer) serverUrl else "https://$host/" + Uri.encode(entry, "/")
    val colors = MaterialTheme.colorScheme
    val open: (String) -> Unit = {
        serverUrl = it
        clear()
        reload++
    }

    Column(Modifier.fillMaxSize()) {
        Box(Modifier.fillMaxWidth().weight(1f).clipToBounds()) {
            // Bingkai perangkat selalu ada; hanya isi web di dalamnya yang bisa digulir.
            BoxWithConstraints(Modifier.fillMaxSize().padding(6.dp), Alignment.TopCenter) {
                val density = LocalDensity.current.density
                val device = PreviewUi.device
                val edge = device.bezel * density * 2
                val scale = minOf(
                    1f,
                    (constraints.maxWidth - edge) / (device.width * density),
                    (constraints.maxHeight - edge) / (device.height * density)
                ).coerceAtLeast(0.05f)
                val shape = RoundedCornerShape(device.corner.dp)
                Box(
                    Modifier.size((device.width * scale + device.bezel * 2).dp, (device.height * scale + device.bezel * 2).dp)
                        .background(colors.surfaceContainerHighest, shape)
                        .border(1.5.dp, colors.outline, shape)
                        .padding(device.bezel.dp)
                ) {
                    if (url.isEmpty()) Text(
                        stringResource(R.string.server_idle), Modifier.padding(8.dp),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant
                    ) else key(url, reload) {
                        SitePreview(url, Modifier.fillMaxSize().clipToBounds(), device.width to device.height, ::log)
                    }
                }
            }
            // Console seperti tab sendiri; WebView tetap hidup di belakangnya.
            if (PreviewUi.console || (useServer && url.isEmpty())) Surface(
                Modifier.fillMaxSize(),
                color = colors.surfaceContainerLow, border = BorderStroke(1.dp, colors.outlineVariant)
            ) {
                Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 4.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.console_title), Modifier.weight(1f), style = MaterialTheme.typography.labelMedium)
                        if (serverProject && entry != null) Pill(
                            stringResource(if (useServer) R.string.mode_static else R.string.mode_server), Tone.PREVIEW
                        ) {
                            server = !useServer
                            clear()
                        }
                        if (problems.isNotEmpty()) Pill(stringResource(R.string.ask_ai), Tone.KEEP) {
                            onFix(context.getString(R.string.preview_fix, if (useServer) "server" else entry, problems.joinToString("; ")))
                        }
                        Pill(stringResource(R.string.clear_chat), Tone.VIEW) { clear() }
                    }
                    if (useServer) ServerPanel(repo, nodes, open)
                    if (logs.isEmpty()) Text(stringResource(R.string.console_empty), style = MaterialTheme.typography.bodySmall)
                    // Terbaru di atas.
                    logs.asReversed().forEach { (message, error) ->
                        Text(
                            message, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall,
                            color = if (error) colors.error else colors.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

/** Tanpa jembatan ke aplikasi dan tanpa akses file, karena skripnya bisa berasal dari AI. */
@Composable
private fun SitePreview(url: String, modifier: Modifier, frame: Pair<Int, Int>, onLog: (String, Boolean) -> Unit) {
    val assets = LocalPreviewAssets.current
    val host = assets?.host ?: PREVIEW_HOST
    var dead by remember { mutableStateOf(false) }
    if (dead) {
        Text(stringResource(R.string.preview_crashed), modifier)
        return
    }
    val density = LocalDensity.current.density
    BoxWithConstraints(modifier) {
        val spaceWidth = constraints.maxWidth
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            // WebView dibungkus agar bisa dibuat selebar layar tiruan lalu diperkecil; sentuhan ikut menyesuaikan.
            factory = { context ->
                val web = WebView(context).apply {
                    webChromeClient = object : WebChromeClient() {
                        override fun onConsoleMessage(message: ConsoleMessage): Boolean {
                            val error = message.messageLevel() == ConsoleMessage.MessageLevel.ERROR
                            val prefix = if (error) "JS baris ${message.lineNumber()}: " else ""
                            onLog(prefix + message.message().take(160), error)
                            return true
                        }
                    }
                    settings.javaScriptEnabled = true
                    settings.domStorageEnabled = true
                    settings.allowFileAccess = false
                    settings.allowContentAccess = false
                    settings.useWideViewPort = true
                    settings.loadWithOverviewMode = true
                    settings.cacheMode = WebSettings.LOAD_NO_CACHE
                    webViewClient = object : WebViewClient() {
                        // Tanpa ini, halaman yang terlalu berat ikut menutup seluruh aplikasi.
                        override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                            dead = true
                            return true
                        }
                        override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                            if (request.isForMainFrame && request.url.host == "localhost")
                                onLog("Server tidak bisa dihubungi: ${error.description}. Jalankan dulu di Termux.", true)
                        }
                        // Hanya halaman web biasa; skema lain (intent:, tel:) diabaikan.
                        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) =
                            request.url.scheme !in listOf("http", "https")

                        override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest) =
                            if (request.url.host == host) {
                                val path = request.url.path.orEmpty().removePrefix("/")
                                val file = if (path.isEmpty() || path.endsWith("/")) path + "index.html" else path
                                val response = assets?.open(file)
                                // Dipanggil di thread latar, jadi dilaporkan lewat thread tampilan.
                                if (response?.statusCode == 404 && file != "favicon.ico") view.post { onLog("File tidak ada: $file", true) }
                                response
                            } else null
                    }
                    loadUrl(url)
                }
                FrameLayout(context).apply {
                    addView(web, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
                }
            },
            update = { box ->
                val web = box.getChildAt(0)
                val width = (frame.first * density).toInt()
                val height = (frame.second * density).toInt()
                val scale = spaceWidth.toFloat() / width
                web.layoutParams = FrameLayout.LayoutParams(width, height)
                web.pivotX = 0f
                web.pivotY = 0f
                web.scaleX = scale
                web.scaleY = scale
            },
            onRelease = { (it.getChildAt(0) as WebView).destroy() }
        )
    }
}
