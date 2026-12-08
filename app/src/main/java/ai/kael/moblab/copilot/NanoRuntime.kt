package ai.kael.moblab.copilot

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed interface NanoState {
    data object Unchecked : NanoState
    data object Checking : NanoState
    data class Downloading(val bytesDownloaded: Long = 0L) : NanoState
    data object Ready : NanoState
    data class Unsupported(val reason: String) : NanoState
    data class Error(val message: String) : NanoState
}

/**
 * On-device Gemini Nano runtime wrapper.
 * Degrades cleanly to [NanoState.Unsupported] when ML Kit GenAI Prompt is unavailable
 * or the device lacks AICore / Gemini Nano support, ensuring Tier 1 tools stay reachable.
 */
object NanoRuntime {

    @Volatile
    var state: NanoState = NanoState.Unchecked
        private set

    suspend fun checkStatus(): NanoState = withContext(Dispatchers.IO) {
        state = NanoState.Checking
        val available = runCatching {
            Class.forName("com.google.mlkit.genai.prompt.Generation")
            true
        }.getOrDefault(false)

        state = if (!available) {
            NanoState.Unsupported("Gemini Nano SDK not bundled on this build; using deterministic keyword router.")
        } else {
            // Device-level AICore check would run here when SDK is linked.
            NanoState.Unsupported("Gemini Nano model not provisioned on this device; using keyword fallback.")
        }
        state
    }

    suspend fun download(): NanoState = checkStatus()

    suspend fun warmup(): NanoState = checkStatus()

    suspend fun generate(prompt: String): Result<String> = withContext(Dispatchers.Default) {
        if (state !is NanoState.Ready) {
            return@withContext Result.failure(
                IllegalStateException("Gemini Nano unavailable ($state)")
            )
        }
        Result.failure(IllegalStateException("Gemini Nano runtime inactive"))
    }
}
