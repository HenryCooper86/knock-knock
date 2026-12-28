package net.bionicloud.knock

import android.content.Context
import java.io.File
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

    data class State(
        /** Null until the phone has joined a network. */
        val device: Device? = null,
        val joining: Boolean = false,
        /** The code an admin has to enter, while the phone waits to be let in. */
        val code: String? = null,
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

    fun join(context: Context, link: String, name: String) {
        val dir = dir(context.applicationContext)
        update { copy(joining = true, code = null, joinError = null) }
        worker.execute {
            try {
                val out = Mobile.join(dir, link, name, Asker { code -> update { copy(code = code) } })
                update { copy(joining = false, code = null, device = device(out), problem = null) }
            } catch (e: Exception) {
                val stopped = e.message == "stopped waiting"
                update { copy(joining = false, code = null, joinError = if (stopped) null else sentence(e.message)) }
            }
        }
    }

    fun cancelJoin() = Mobile.cancelJoin()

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
