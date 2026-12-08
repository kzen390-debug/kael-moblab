package ai.kael.moblab.security

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class SecurityFinding(
    val id: String,
    val title: String,
    val severity: String,
    val category: String,
    val summary: String,
    val rawOutput: String,
    val timestampMs: Long = System.currentTimeMillis()
)

data class WrittenReport(
    val jsonFile: File,
    val htmlFile: File
)

object ReportWriter {

    fun writeReport(
        filesDir: File,
        title: String,
        findings: List<SecurityFinding>,
        timestampMs: Long = System.currentTimeMillis()
    ): WrittenReport {
        val reportsDir = File(filesDir, "reports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(timestampMs))
        val jsonFile = File(reportsDir, "kael-report-$stamp.json")
        val htmlFile = File(reportsDir, "kael-report-$stamp.html")

        jsonFile.writeText(renderJson(title, findings, timestampMs), Charsets.UTF_8)
        htmlFile.writeText(renderHtml(title, findings, timestampMs), Charsets.UTF_8)
        return WrittenReport(jsonFile, htmlFile)
    }

    fun buildShareIntent(context: Context, file: File): Intent {
        val mime = if (file.name.endsWith(".html")) "text/html" else "application/json"
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
        return Intent(Intent.ACTION_SEND).apply {
            type = mime
            putExtra(Intent.EXTRA_STREAM, uri)
            putExtra(Intent.EXTRA_SUBJECT, "KAEL MobLab Report: ${file.name}")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    internal fun renderJson(title: String, findings: List<SecurityFinding>, timestampMs: Long): String {
        val sb = StringBuilder()
        sb.append("{\n")
        sb.append("  \"title\": \"${escapeJson(title)}\",\n")
        sb.append("  \"generatedAtMs\": $timestampMs,\n")
        sb.append("  \"findingCount\": ${findings.size},\n")
        sb.append("  \"findings\": [")
        if (findings.isNotEmpty()) sb.append("\n")
        findings.forEachIndexed { idx, f ->
            sb.append("    {\n")
            sb.append("      \"id\": \"${escapeJson(f.id)}\",\n")
            sb.append("      \"title\": \"${escapeJson(f.title)}\",\n")
            sb.append("      \"severity\": \"${escapeJson(f.severity)}\",\n")
            sb.append("      \"category\": \"${escapeJson(f.category)}\",\n")
            sb.append("      \"summary\": \"${escapeJson(f.summary)}\",\n")
            sb.append("      \"rawOutput\": \"${escapeJson(f.rawOutput)}\",\n")
            sb.append("      \"timestampMs\": ${f.timestampMs}\n")
            sb.append("    }")
            if (idx < findings.lastIndex) sb.append(",")
            sb.append("\n")
        }
        sb.append("  ]\n}\n")
        return sb.toString()
    }

    internal fun renderHtml(title: String, findings: List<SecurityFinding>, timestampMs: Long): String {
        val items = if (findings.isEmpty()) {
            "<p>No findings recorded.</p>"
        } else {
            findings.joinToString("\n") { f ->
                """
                <section class="finding">
                  <h3>[${escapeHtml(f.severity)}] ${escapeHtml(f.title)}</h3>
                  <p><strong>Category:</strong> ${escapeHtml(f.category)}</p>
                  <p>${escapeHtml(f.summary)}</p>
                  <pre>${escapeHtml(f.rawOutput)}</pre>
                </section>
                """.trimIndent()
            }
        }
        return """
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8"/>
          <title>${escapeHtml(title)}</title>
          <style>
            body { font-family: system-ui, sans-serif; background: #0b1220; color: #e2e8f0; margin: 24px; }
            .finding { background: #111c33; border: 1px solid #233554; border-radius: 10px; padding: 14px; margin-bottom: 14px; }
            pre { background: #060b14; padding: 10px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; }
          </style>
        </head>
        <body>
          <h1>${escapeHtml(title)}</h1>
          <p>Generated: $timestampMs | Findings: ${findings.size}</p>
          $items
        </body>
        </html>
        """.trimIndent()
    }

    private fun escapeJson(s: String): String = buildString(s.length) {
        for (c in s) {
            when (c) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (c.code < 0x20) append("\\u%04x".format(c.code)) else append(c)
            }
        }
    }

    private fun escapeHtml(s: String): String = s
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\"", "&quot;")
        .replace("'", "&#39;")
}
