package net.bionicloud.knock

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import java.lang.ref.WeakReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import net.bionicloud.knock.core.mobile.Mobile
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    /** A knock:// link that was tapped somewhere on the phone, until the join screen has taken it. */
    private var opened by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        Knock.screen = WeakReference(this)
        Knock.load(this)
        if (savedInstanceState == null) take(intent)
        setContent {
            KnockTheme {
                App(opened = opened, taken = { opened = null })
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    private fun take(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) intent.dataString?.let { opened = it }
    }

    override fun onDestroy() {
        if (Knock.screen.get() === this) Knock.screen = WeakReference(null)
        super.onDestroy()
    }

    /**
     * Shows a page for signing in, as a tab of the phone's own browser on top
     * of this screen: that is where the person's passkeys and sign-ins are,
     * and this app sees nothing of what is typed there. The answer returns to
     * the device, which listens on this phone only.
     */
    fun browse(url: String) {
        val page = Uri.parse(url)
        // Only a web page is opened, whatever a provider names.
        if (page.scheme != "https" && page.scheme != "http") return Knock.noBrowser()
        val tab = Intent(Intent.ACTION_VIEW, page)
        // This extra is what asks a browser for a tab in place of a window of its own.
        tab.putExtras(Bundle().apply { putBinder("android.support.customtabs.extra.SESSION", null) })
        try {
            startActivity(tab)
            Knock.browsing = true
        } catch (_: ActivityNotFoundException) {
            Knock.noBrowser()
        }
    }

    /**
     * The answer has arrived, so the tab is closed and this screen is in front
     * again. A browser that opened a window of its own stays where it is: its
     * page then says to return here.
     */
    fun comeBack() {
        if (Knock.browsing) startActivity(Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP))
    }

    override fun onResume() {
        super.onResume()
        // Back from the browser, by itself or because the person closed it.
        // The device knows which: an answer that has arrived still counts.
        if (Knock.browsing) {
            Knock.browsing = false
            Mobile.browserClosed()
        }
    }
}

@Composable
private fun App(opened: String?, taken: () -> Unit) {
    val p = LocalPalette.current
    val state by Knock.state.collectAsStateWithLifecycle()
    var scanning by rememberSaveable { mutableStateOf(false) }
    var scanned by rememberSaveable { mutableStateOf<String?>(null) }
    Box(Modifier.fillMaxSize().background(p.bg).windowInsetsPadding(WindowInsets.safeDrawing)) {
        val device = state.device
        when {
            device != null -> Home(device, state, opened, taken)
            state.code != null -> Waiting(state.code!!, state.signIn)
            else -> {
                Join(state, opened ?: scanned, taken = { taken(); scanned = null }, scan = { scanning = true })
                // Over the join screen, which keeps what was typed in it.
                if (scanning) Scan(found = { scanned = it; scanning = false }, close = { scanning = false })
            }
        }
    }
}

// Joining

/** What a link is, read before it is used. */
private data class LinkInfo(val approval: Boolean, val signIn: Boolean, val servers: List<String>)

private fun inspect(text: String): Result<LinkInfo>? {
    if (text.isBlank()) return null
    return try {
        val o = JSONObject(Mobile.linkInfo(text))
        val servers = o.optJSONArray("servers")
        Result.success(LinkInfo(o.optString("kind") != "invite", o.optBoolean("sign_in"), (0 until (servers?.length() ?: 0)).map { servers!!.getString(it) }))
    } catch (e: Exception) {
        Result.failure(e)
    }
}

@Composable
private fun Join(state: Knock.State, opened: String?, taken: () -> Unit, scan: () -> Unit) {
    val p = LocalPalette.current
    val context = LocalContext.current
    var link by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf(Mobile.deviceName(android.os.Build.MODEL ?: "")) }
    LaunchedEffect(opened) {
        if (opened != null) {
            link = opened
            taken()
        }
    }
    val info = remember(link) { inspect(link) }
    val nameOk = name == Mobile.deviceName(name) && name.isNotEmpty() && name != "phone" || name == "phone"

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 24.dp, vertical = 28.dp)) {
        Image(painterResource(R.drawable.mark), contentDescription = null, modifier = Modifier.size(56.dp).clip(RoundedCornerShape(14.dp)))
        Spacer(Modifier.height(28.dp))
        Title("Join a network")
        Spacer(Modifier.height(10.dp))
        Body("Scan the code on your admin's screen, or paste the link they gave you. A knock:// link that you tap on this phone also opens here.")
        Spacer(Modifier.height(28.dp))

        Label("Link")
        Field(link, { link = it.trim() }, placeholder = "knock://…", mono = true, lines = 4)
        Spacer(Modifier.height(10.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Quiet("Scan a code", Icons.Scan, scan)
            Quiet("Paste", Icons.Copy) {
                val clip = context.getSystemService(ClipboardManager::class.java).primaryClip
                clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString()?.let { link = it.trim() }
            }
        }
        info?.onSuccess {
            Spacer(Modifier.height(14.dp))
            Note(
                Icons.Server, p.soft,
                "Leads to " + it.servers.joinToString(" or ") + ". " +
                    if (!it.approval) "It lets this phone in at once."
                    else if (it.signIn) "An admin has to let this phone in: you can sign in to show them who you are, or give them a code."
                    else "An admin has to let this phone in: you will get a code to give them.",
            )
        }?.onFailure {
            Spacer(Modifier.height(14.dp))
            Note(Icons.Bad, p.bad, Knock.sentence(it.message))
        }
        Spacer(Modifier.height(24.dp))

        Label("Name of this phone")
        Field(name, { name = it.lowercase() }, placeholder = "phone", mono = true, lines = 1)
        Spacer(Modifier.height(8.dp))
        Small(if (nameOk) "The others reach this phone by this name." else "Use a-z, 0-9 and hyphens, up to 63 characters.", if (nameOk) p.faint else p.bad)
        Spacer(Modifier.height(28.dp))

        Action(if (state.joining) "Joining…" else "Join", enabled = info?.isSuccess == true && nameOk && !state.joining) {
            Knock.join(context, link, name)
        }
        state.joinError?.let {
            Spacer(Modifier.height(16.dp))
            Note(Icons.Bad, p.bad, it)
        }
        Spacer(Modifier.height(32.dp))
        Small("This phone checks every change to the network itself. The server cannot let anyone in, and neither can this app.", p.faint)
    }
}

@Composable
private fun Waiting(code: String, signIn: Knock.SignIn?) {
    val p = LocalPalette.current
    val context = LocalContext.current
    var copied by remember { mutableStateOf(false) }
    LaunchedEffect(copied) {
        if (copied) {
            delay(2000)
            copied = false
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 24.dp, vertical = 28.dp)) {
        Image(painterResource(R.drawable.mark), contentDescription = null, modifier = Modifier.size(56.dp).clip(RoundedCornerShape(14.dp)))
        Spacer(Modifier.height(28.dp))
        Title("Waiting to be let in")
        Spacer(Modifier.height(10.dp))
        when {
            signIn == null -> Body("Give this code to your admin. They type it into their dashboard and this phone joins by itself.")
            signIn.done -> {
                Body("Your admin now sees who is asking, and decides. This phone joins by itself when they let it in.")
                Spacer(Modifier.height(18.dp))
                Note(Icons.Ok, p.ok, if (signIn.email.isEmpty()) "You are signed in." else "Signed in as ${signIn.email}.")
                Spacer(Modifier.height(24.dp))
                Label("They can also use this code")
            }
            else -> {
                Body("Sign in, and your admin sees who is asking. Or give them the code below. Either way they decide, and this phone joins by itself.")
                Spacer(Modifier.height(22.dp))
                Action(if (signIn.busy) "Signing in…" else "Sign in at ${signIn.provider}", enabled = !signIn.busy) { Knock.signIn() }
                Spacer(Modifier.height(10.dp))
                Small("It opens this phone's browser. This app sees nothing of what you type there.", p.faint)
                signIn.problem?.let {
                    Spacer(Modifier.height(14.dp))
                    Note(Icons.Bad, p.bad, "$it The code below still works.")
                }
                Spacer(Modifier.height(24.dp))
                Label("Or the code")
            }
        }
        if (signIn == null) Spacer(Modifier.height(28.dp))
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(p.panel).border(1.dp, p.line, RoundedCornerShape(16.dp))
                .clickable(onClickLabel = "Copy the code") { copy(context, "Code", code); copied = true }
                .padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // On one line, as large as fits: a code that breaks in the middle of a group is hard to read out.
            Text(
                code, color = p.accent, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium, letterSpacing = 2.sp, textAlign = TextAlign.Center,
                maxLines = 1, softWrap = false, autoSize = TextAutoSize.StepBased(minFontSize = 14.sp, maxFontSize = 30.sp, stepSize = 1.sp),
            )
            Spacer(Modifier.height(10.dp))
            Small(if (copied) "Copied" else "Tap to copy", p.faint)
        }
        Spacer(Modifier.height(16.dp))
        Small("Read it to them or send it. The code is how they know it is this phone: a name proves nothing.", p.faint)
        Spacer(Modifier.height(28.dp))
        Action("Stop waiting", primary = false) { Knock.cancelJoin() }
    }
}

// Connected

@Composable
private fun Home(device: Knock.Device, state: Knock.State, opened: String?, taken: () -> Unit) {
    val p = LocalPalette.current
    val context = LocalContext.current
    var leaving by remember { mutableStateOf(false) }
    var refused by remember { mutableStateOf(false) }
    val on = state.phase == Knock.Phase.On || state.phase == Knock.Phase.Starting

    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) KnockVpnService.connect(context) else refused = true
    }
    val connect = {
        refused = false
        // Android asks the person once whether this app may be a VPN.
        val ask = VpnService.prepare(context)
        if (ask != null) permission.launch(ask) else KnockVpnService.connect(context)
    }

    // While connected and on screen, ask the device how it is doing.
    LaunchedEffect(state.phase) {
        while (state.phase == Knock.Phase.On) {
            val status = withContext(Dispatchers.IO) {
                try {
                    KnockVpnService.session?.status()?.let { Status.parse(it) }
                } catch (_: Exception) {
                    null
                }
            }
            if (status != null) Knock.update { if (phase == Knock.Phase.On) copy(status = status) else this }
            delay(1500)
        }
    }
    var already by remember { mutableStateOf(false) }
    LaunchedEffect(opened) {
        if (opened != null) {
            already = true
            taken()
        }
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 24.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Image(painterResource(R.drawable.mark), contentDescription = null, modifier = Modifier.size(44.dp).clip(RoundedCornerShape(11.dp)))
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(device.network, color = p.bright, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.semantics { heading() })
                Text("${device.name}  ${device.ip}", color = p.soft, fontFamily = FontFamily.Monospace, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Spacer(Modifier.height(22.dp))

        val status = state.status
        val (headline, detail, tone) = when (state.phase) {
            Knock.Phase.Starting -> Triple("Connecting…", "Building the tunnel.", p.soft)
            Knock.Phase.Stopping -> Triple("Disconnecting…", "", p.soft)
            Knock.Phase.Off -> Triple("Not connected", "Turn it on to reach the other devices.", p.faint)
            Knock.Phase.On -> when {
                status == null -> Triple("Connected", "Asking the server what is new.", p.ok)
                status.connected -> Triple("Connected", "The server at ${status.server} is reachable.", p.ok)
                else -> Triple("Connected", (if (status.serverError.isNotEmpty()) Knock.sentence(status.serverError) else "The server is not reachable.") + " Devices that are connected stay connected.", p.warn)
            }
        }
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(p.panel).border(1.dp, p.line, RoundedCornerShape(18.dp)).padding(start = 20.dp, end = 16.dp, top = 18.dp, bottom = 18.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.size(10.dp).clip(CircleShape).background(tone))
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Text(headline, color = p.bright, fontSize = 18.sp, fontWeight = FontWeight.Medium)
                if (detail.isNotEmpty()) Text(detail, color = p.soft, fontSize = 13.sp, lineHeight = 18.sp)
            }
            Spacer(Modifier.width(12.dp))
            Switch(
                checked = on,
                onCheckedChange = { if (it) connect() else KnockVpnService.disconnect(context) },
                enabled = state.phase == Knock.Phase.On || state.phase == Knock.Phase.Off,
                colors = SwitchDefaults.colors(
                    checkedTrackColor = p.fill, checkedThumbColor = p.onFill, checkedBorderColor = p.fill,
                    uncheckedTrackColor = p.raised, uncheckedThumbColor = p.soft, uncheckedBorderColor = p.line,
                ),
                modifier = Modifier.semantics { contentDescription = "Connection" },
            )
        }

        if (refused) Warning("Android did not let this app be a VPN, so it cannot connect. Turn it on again and choose OK when Android asks.", p.warn)
        state.problem?.let { Warning(it, p.bad) }
        if (already) Warning("This phone is already in ${device.network}. To use the link you opened, leave this network first.", p.warn)
        if (state.phase == Knock.Phase.On && status != null) {
            if (!status.policy) Warning("No rules have been signed yet, so nothing is open. An admin opens doors in the dashboard.", p.warn)
            if (status.unmet.isNotEmpty()) Warning("This phone does not meet what the rules require, so the others let it open nothing. It must run: " + status.unmet.joinToString("; ") + ".", p.warn)
            if (status.peers.any { it.forked }) Warning("Another device has a different history of this network. The server may be hiding a change. Tell your admin before you rely on this network.", p.bad)
            else if (status.peers.any { it.ahead }) Warning("Another device knows changes this phone was not given. If this stays, the server may be holding them back.", p.warn)
            if (status.dnsProblem.isNotEmpty()) Warning(Knock.sentence(status.dnsProblem), p.warn)

            val (linked, shut) = status.peers.partition { it.linked }
            Spacer(Modifier.height(26.dp))
            Section("Devices", if (linked.isEmpty()) "" else "${linked.count { it.connected }} of ${linked.size} reachable")
            if (linked.isEmpty()) {
                Body(if (status.policy) "No rule lets this phone open anything, or anything open this phone." else "Nothing to show yet.")
            }
            linked.forEach { PeerRow(it, device.network) }
            if (status.routes.isNotEmpty()) {
                Spacer(Modifier.height(22.dp))
                Section("Networks behind devices", "")
                status.routes.forEach { RouteRow(it) }
            }
            if (shut.isNotEmpty()) {
                Spacer(Modifier.height(18.dp))
                Small("${shut.size} more ${if (shut.size == 1) "device is" else "devices are"} on the network with no door between ${if (shut.size == 1) "it" else "them"} and this phone.", p.faint)
            }
            if (status.blocked > 0) {
                Spacer(Modifier.height(8.dp))
                Small("This phone refused some traffic lately because no rule allows it.", p.faint)
            }
        }

        Spacer(Modifier.height(36.dp))
        Quiet("Leave this network", Icons.Trash) { leaving = true }
        Spacer(Modifier.height(10.dp))
        Small("knock ${Mobile.version()}. This phone checks every change to the network itself and enforces the rules itself.", p.faint)
    }

    if (leaving) {
        AlertDialog(
            onDismissRequest = { leaving = false },
            containerColor = p.panel, titleContentColor = p.bright, textContentColor = p.soft,
            title = { Text("Leave ${device.network}?") },
            text = { Text("This phone forgets its keys and cannot come back without a new link. The network still lists ${device.name} until an admin removes it there.") },
            confirmButton = {
                Text(
                    "Leave", color = p.bad, fontWeight = FontWeight.Medium,
                    modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(enabled = state.phase == Knock.Phase.Off, role = Role.Button) { leaving = false; Knock.leave(context) }.padding(horizontal = 14.dp, vertical = 10.dp),
                )
            },
            dismissButton = {
                Text("Stay", color = p.ink, modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(role = Role.Button) { leaving = false }.padding(horizontal = 14.dp, vertical = 10.dp))
            },
        )
        // The keys are in use while connected.
        LaunchedEffect(Unit) { if (state.phase != Knock.Phase.Off) KnockVpnService.disconnect(context) }
    }
}

@Composable
private fun PeerRow(peer: Peer, network: String) {
    val p = LocalPalette.current
    val context = LocalContext.current
    val (text, tone) = when {
        !peer.connected -> "not reachable" to p.faint
        peer.path == "direct" -> (if (peer.rttMillis > 0) "direct, %.0f ms".format(peer.rttMillis) else "direct") to p.ok
        peer.path == "through" && peer.through.isNotEmpty() -> "through ${peer.through}" to p.accent
        peer.path == "relay" -> "through a server" to p.accent
        else -> "connected" to p.ok
    }
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
            .clickable(onClickLabel = "Copy the name") { copy(context, "Name", "${peer.name}.$network.internal") }
            .padding(vertical = 12.dp, horizontal = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(40.dp).clip(RoundedCornerShape(11.dp)).background(p.raised), contentAlignment = Alignment.Center) {
            Icon(Icons.Laptop, contentDescription = null, tint = if (peer.connected) p.ink else p.faint, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(peer.name, color = if (peer.connected) p.bright else p.soft, fontSize = 16.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val opens = if (peer.unmet.isNotEmpty()) "must first run: " + peer.unmet.joinToString("; ") else if (peer.out.isEmpty() || peer.out == "nothing") "opens things here; you open nothing there" else "you can open ${words(peer.out)}"
            Text(opens, color = p.soft, fontSize = 13.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(10.dp))
        Column(horizontalAlignment = Alignment.End) {
            Text(text, color = tone, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(peer.ip, color = p.faint, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
        }
    }
}

@Composable
private fun RouteRow(route: Route) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().padding(vertical = 12.dp, horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(40.dp).clip(RoundedCornerShape(11.dp)).background(p.raised), contentAlignment = Alignment.Center) {
            Icon(Icons.Router, contentDescription = null, tint = if (route.problem.isEmpty()) p.ink else p.faint, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(route.name, color = p.bright, fontSize = 16.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(if (route.problem.isNotEmpty()) Knock.sentence(route.problem) else "through ${route.via}; you can open ${words(route.allow)}", color = if (route.problem.isNotEmpty()) p.warn else p.soft, fontSize = 13.sp)
        }
        Spacer(Modifier.width(10.dp))
        Text(route.prefix, color = p.faint, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
    }
}

// Pieces

/** The rules write "any" for every service; a person reads "everything". */
private fun words(services: String) = if (services == "any") "everything" else services

private fun copy(context: Context, label: String, text: String) {
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(label, text))
}

@Composable
private fun Title(text: String) {
    Text(text, color = LocalPalette.current.bright, fontSize = 30.sp, lineHeight = 36.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.4).sp, modifier = Modifier.semantics { heading() })
}

@Composable
private fun Body(text: String) {
    Text(text, color = LocalPalette.current.soft, fontSize = 16.sp, lineHeight = 24.sp)
}

@Composable
private fun Small(text: String, color: Color) {
    Text(text, color = color, fontSize = 13.sp, lineHeight = 19.sp)
}

@Composable
private fun Label(text: String) {
    Text(text, color = LocalPalette.current.ink, fontSize = 14.sp, fontWeight = FontWeight.Medium, modifier = Modifier.padding(bottom = 8.dp))
}

@Composable
private fun Section(title: String, aside: String) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().padding(bottom = 6.dp, start = 4.dp, end = 4.dp), verticalAlignment = Alignment.Bottom) {
        Text(title, color = p.bright, fontSize = 17.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f).semantics { heading() })
        if (aside.isNotEmpty()) Text(aside, color = p.soft, fontSize = 13.sp)
    }
}

@Composable
private fun Field(value: String, change: (String) -> Unit, placeholder: String, mono: Boolean, lines: Int) {
    val p = LocalPalette.current
    val style = TextStyle(color = p.bright, fontSize = 15.sp, lineHeight = 21.sp, fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default)
    BasicTextField(
        value = value, onValueChange = change, textStyle = style, cursorBrush = SolidColor(p.accent),
        singleLine = lines == 1, maxLines = lines,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false, keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done),
        modifier = Modifier.fillMaxWidth(),
        decorationBox = { inner ->
            Box(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.panel).border(1.dp, p.line, RoundedCornerShape(12.dp))
                    .heightIn(min = if (lines == 1) 48.dp else 96.dp).padding(horizontal = 14.dp, vertical = 13.dp),
            ) {
                if (value.isEmpty()) Text(placeholder, style = style.copy(color = p.faint))
                inner()
            }
        },
    )
}

/** The one thing to do on a screen, in amber; or, not primary, a way out of it. */
@Composable
private fun Action(text: String, primary: Boolean = true, enabled: Boolean = true, click: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(14.dp)
    val base = Modifier.fillMaxWidth().heightIn(min = 52.dp).clip(shape)
    val look = when {
        !primary -> base.border(1.dp, p.line, shape)
        enabled -> base.background(p.fill)
        else -> base.background(p.raised)
    }
    Box(look.clickable(enabled = enabled, role = Role.Button, onClick = click), contentAlignment = Alignment.Center) {
        Text(text, color = if (!primary) p.ink else if (enabled) p.onFill else p.faint, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
    }
}

/** Something that can be done and need not be. */
@Composable
private fun Quiet(text: String, icon: ImageVector, click: () -> Unit) {
    val p = LocalPalette.current
    Row(
        Modifier.clip(RoundedCornerShape(10.dp)).border(1.dp, p.line, RoundedCornerShape(10.dp)).clickable(role = Role.Button, onClick = click).heightIn(min = 44.dp).padding(horizontal = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(icon, contentDescription = null, tint = p.soft, modifier = Modifier.size(16.dp))
        Text(text, color = p.ink, fontSize = 14.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun Note(icon: ImageVector, tone: Color, text: String) {
    Row(verticalAlignment = Alignment.Top) {
        Icon(icon, contentDescription = null, tint = tone, modifier = Modifier.padding(top = 2.dp).size(16.dp))
        Spacer(Modifier.width(10.dp))
        Text(text, color = tone, fontSize = 14.sp, lineHeight = 20.sp, modifier = Modifier.widthIn(max = 520.dp))
    }
}

@Composable
private fun Warning(text: String, tone: Color) {
    val p = LocalPalette.current
    Spacer(Modifier.height(12.dp))
    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(tone.copy(alpha = 0.1f)).padding(horizontal = 16.dp, vertical = 14.dp), verticalAlignment = Alignment.Top) {
        Icon(Icons.Info, contentDescription = null, tint = tone, modifier = Modifier.padding(top = 2.dp).size(16.dp))
        Spacer(Modifier.width(12.dp))
        Text(text, color = p.ink, fontSize = 14.sp, lineHeight = 20.sp)
    }
}
