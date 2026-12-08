package ai.kael.moblab.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ReportWriterTest {

    @Test
    fun writesJsonAndSanitizedHtmlWithRawOutput() {
        val dir = File(System.getProperty("java.io.tmpdir"), "kael-report-test-${System.nanoTime()}")
        try {
            val finding = SecurityFinding(
                id = "F-1",
                title = "Open <script>Port</script>",
                severity = "HIGH",
                category = "LAN",
                summary = "Found \"exposed\" admin port",
                rawOutput = "192.168.1.1 80 open http HTTP/1.1 200 OK"
            )
            val written = ReportWriter.writeReport(dir, "Field Audit", listOf(finding), 1_700_000_000_000L)
            assertTrue(written.jsonFile.exists())
            assertTrue(written.htmlFile.exists())

            val json = written.jsonFile.readText()
            assertTrue(json.contains("192.168.1.1 80 open http"))
            assertTrue(json.contains("\\\"exposed\\\""))

            val html = written.htmlFile.readText()
            assertFalse(html.contains("<script>"))
            assertTrue(html.contains("&lt;script&gt;"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
