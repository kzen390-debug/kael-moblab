package ai.kael.moblab.copilot

import ai.kael.moblab.model.WifiApItem
import ai.kael.moblab.security.RootStatus

data class CopilotTurn(
    val role: String, // "user", "assistant", "tool"
    val text: String,
    val timestampMs: Long = System.currentTimeMillis()
)

object TokenTrimmer {
    private val PRIORITY = Regex("\\b(open|CRITICAL|HIGH|WPS|PMKID|error)\\b", RegexOption.IGNORE_CASE)

    /**
     * Trims tool output to roughly [maxTokens] (4 chars/token heuristic),
     * always retaining matching priority lines plus head (40%) and tail (60%) context.
     */
    fun trim(text: String, maxTokens: Int = 2_600): String {
        val maxChars = maxTokens * 4
        if (text.length <= maxChars) return text

        val lines = text.lines()
        val keepIndices = sortedSetOf<Int>()
        var used = 0

        lines.forEachIndexed { idx, line ->
            if (PRIORITY.containsMatchIn(line) && used + line.length + 1 <= maxChars) {
                keepIndices += idx
                used += line.length + 1
            }
        }

        val remaining = (maxChars - used - 32).coerceAtLeast(0)
        var headBudget = (remaining * 0.4).toInt()
        var tailBudget = remaining - headBudget

        for (i in lines.indices) {
            if (i in keepIndices) continue
            val cost = lines[i].length + 1
            if (cost <= headBudget) {
                keepIndices += i
                headBudget -= cost
            } else break
        }
        for (i in lines.lastIndex downTo 0) {
            if (i in keepIndices) continue
            val cost = lines[i].length + 1
            if (cost <= tailBudget) {
                keepIndices += i
                tailBudget -= cost
            } else break
        }

        val out = StringBuilder()
        var prev = -1
        for (idx in keepIndices) {
            if (prev != -1 && idx > prev + 1) out.append("... [trimmed ${idx - prev - 1} lines] ...\n")
            out.append(lines[idx]).append('\n')
            prev = idx
        }
        return out.toString().trimEnd()
    }
}

object CopilotEngine {
    const val MAX_ROUNDS = 3
    const val TOKEN_BUDGET = 2_600

    suspend fun runTurn(
        userPrompt: String,
        rootStatus: RootStatus,
        nanoState: NanoState,
        envHeader: String,
        executeTool: suspend (ToolCall) -> String,
        modelGenerate: suspend (String) -> Result<String> = NanoRuntime::generate
    ): List<CopilotTurn> {
        val turns = mutableListOf<CopilotTurn>()

        // Deterministic keyword fallback whenever Nano is not Ready
        if (nanoState !is NanoState.Ready) {
            val routed = CopilotToolBridge.routeFallback(userPrompt)
            return if (routed != null) {
                val raw = executeTool(routed)
                val trimmed = TokenTrimmer.trim(raw, TOKEN_BUDGET)
                turns += CopilotTurn("tool", "${routed.name} ->\n$trimmed")
                turns += CopilotTurn("assistant", "Executed `${routed.name}` via keyword router (Nano unavailable).\n$trimmed")
                turns
            } else {
                turns += CopilotTurn(
                    "assistant",
                    "Gemini Nano is unavailable ($nanoState). Try: `scan lan`, `scan ports <ip>`, `dns <domain>`, `detect evil twin`, `audit ap`, or `explain`."
                )
                turns
            }
        }

        var workingPrompt = "$envHeader\nUser: $userPrompt"
        for (round in 1..MAX_ROUNDS) {
            val reply = modelGenerate(workingPrompt).getOrElse { err ->
                turns += CopilotTurn("assistant", "error: ${err.message ?: "model generation failed"}")
                return turns
            }
            val parsedCall = CopilotToolBridge.parseCall(reply)
            if (parsedCall == null) {
                turns += CopilotTurn("assistant", reply)
                return turns
            }
            val raw = executeTool(parsedCall)
            val trimmed = TokenTrimmer.trim(raw, TOKEN_BUDGET)
            turns += CopilotTurn("tool", "${parsedCall.name} ->\n$trimmed")
            workingPrompt = "$workingPrompt\nFunctionResponse(${parsedCall.name}):\n$trimmed"
        }

        turns += CopilotTurn("assistant", "Stopped after $MAX_ROUNDS tool rounds (budget guard).")
        return turns
    }
}
