package ai.kael.moblab.security.capture

sealed interface MonitorPaneState {
    data class PostureOnly(
        val reason: String = "Needs monitor mode (T2) for live frame events."
    ) : MonitorPaneState

    data class ActiveStream(
        val iface: String,
        val channel: Int
    ) : MonitorPaneState
}
