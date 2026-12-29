package net.bionicloud.knock

import android.content.Context
import java.io.File
import java.lang.ref.WeakReference
import java.util.concurrent.Executors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import net.bionicloud.knock.core.mobile.Asker
import net.bionicloud.knock.core.mobile.Mobile
import org.json.JSONObject

/** What the screens show. One instance for the app: the service changes it, the screens read it. */
object Knock {
    /** This phone as a device of a network. */
    data class Device(val name: String, val ip: String, val network: String)

    enum class Phase { Off, Starting, On, Stopping }

    /** Signing in while the phone waits to be let in, at a network that offers it. */
    data class SignIn(
        /** Where people of this network sign in, as the name of the site. */
        val provider: String,
        /** The browser is open, or its answer is being checked. */
        val busy: Boolean = false,
        val done: Boolean = false,
        /** Who signed in. Empty if that could not be read. */
        val email: String = "",
        val problem: String? = null,
    )

    data class State(
        /** Null until the phone has joined a network. */
        val device: Device? = null,
        val joining: Boolean = false,
        /** The code an admin has to enter, while the phone waits to be let in. */
        val code: String? = null,
        /** Null if nobody can sign in: the network does not offer it, or the phone has not heard yet. */
        val signIn: SignIn? = null,
        val joinError: String? = null,
        val phase: Phase = Phase.Off,
        /** Why the connection ended or did not start, if it was not the person's doing. */
        val problem: String? = null,
        val status: Status? = null,
    )

    private val flow = MutableStateFlow(State())
    val state: StateFlow<State> = flow

    fun update(change: State.() -> State) = flow.update(change)

    /** Joining waits for an admin, so it has a thread of its own. */
    private val worker = Executors.newSingleThreadExecutor()

    /** Where the device's keys and its copy of the signed log are kept. Only this app can read it. */
    fun dir(context: Context): String = File(context.filesDir, "knock").path

    private fun device(json: String): Device? {
        if (json.isEmpty()) return null
        return try {
            val o = JSONObject(json)
            Device(o.getString("name"), o.getString("ip"), o.getString("network"))
        } catch (_: Exception) {
            null
        }
    }

    /** Reads from storage whether this phone has joined a network. */
    fun load(context: Context) {
        val d = device(Mobile.enrolled(dir(context)))
        update { copy(device = d) }
    }

    /** The screen, while there is one: a browser is opened from it and comes back to it. */
    var screen = WeakReference<MainActivity>(null)

    /** A browser is open over the screen, for someone to sign in. It outlives a screen that is built anew, as when the phone is turned. */
    @Volatile
    var browsing = false

    /** What the device says while it waits to be let in. It speaks from threads of its own. */
    private val asker = object : Asker {
        override fun code(code: String) = update { copy(code = code) }

        override fun offer(provider: String) = update { copy(signIn = SignIn(provider)) }

        override fun open(url: String) {
            val activity = screen.get()
            // Without a screen nobody can sign in, and the device need not wait for it.
            if (activity == null) Mobile.browserClosed() else activity.runOnUiThread { activity.browse(url) }
        }

        override fun close() {
            screen.get()?.let { it.runOnUiThread { it.comeBack() } }
        }

        override fun signedIn(email: String) = update { copy(signIn = (signIn ?: SignIn("")).copy(busy = false, done = true, email = email, problem = null)) }

        override fun notSignedIn(why: String) = update { copy(signIn = signIn?.copy(busy = false, problem = if (why.isEmpty()) null else sentence(why))) }
    }

    fun join(context: Context, link: String, name: String) {
        val dir = dir(context.applicationContext)
        update { copy(joining = true, code = null, signIn = null, joinError = null) }
        worker.execute {
            try {
                val out = Mobile.join(dir, link, name, asker)
                update { copy(joining = false, code = null, signIn = null, device = device(out), problem = null) }
            } catch (e: Exception) {
                val stopped = e.message == "stopped waiting"
                update { copy(joining = false, code = null, signIn = null, joinError = if (stopped) null else sentence(e.message)) }
            }
        }
    }

    fun cancelJoin() = Mobile.cancelJoin()

    /** The person asked to sign in. The device answers with a page to open. */
    fun signIn() {
        update { copy(signIn = signIn?.copy(busy = true, problem = null)) }
        Mobile.signIn()
    }

    /** The browser could not be shown. */
    fun noBrowser() {
        Mobile.browserClosed()
        update { copy(signIn = signIn?.copy(busy = false, problem = "This phone has no browser to sign in with.")) }
    }

    /** Forgets the network. The connection must be off. */
    fun leave(context: Context) {
        val dir = dir(context.applicationContext)
        worker.execute {
            try {
                Mobile.forget(dir)
                update { State() }
            } catch (e: Exception) {
                update { copy(problem = sentence(e.message)) }
            }
        }
    }

    /** Messages from the Go code start in lower case and have no full stop, as errors do there. */
    fun sentence(message: String?): String {
        val m = message?.trim().orEmpty()
        if (m.isEmpty()) return "Something went wrong."
        val s = m.replaceFirstChar { it.uppercase() }
        return if (s.endsWith(".") || s.endsWith("?") || s.endsWith("!")) s else "$s."
    }
}
