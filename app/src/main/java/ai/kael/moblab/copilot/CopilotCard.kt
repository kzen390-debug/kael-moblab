package ai.kael.moblab.copilot

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun CopilotCard(
    nanoState: NanoState,
    turns: List<CopilotTurn>,
    isBusy: Boolean,
    onSendPrompt: (String) -> Unit
) {
    var input by remember { mutableStateOf("") }
    val quickChips = listOf("scan lan", "audit ap", "detect evil twin", "explain")

    val bannerText = when (nanoState) {
        NanoState.Ready -> "Gemini Nano Ready"
        NanoState.Checking -> "Checking Gemini Nano..."
        is NanoState.Downloading -> "Downloading Gemini Nano..."
        is NanoState.Unsupported -> "Keyword Router Active (Nano Unsupported)"
        is NanoState.Error -> "Keyword Router Active (${nanoState.message})"
        NanoState.Unchecked -> "Copilot Standby"
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(Color(0x1EFFFFFF))
            .border(1.dp, Color(0x33FFFFFF), RoundedCornerShape(20.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Field Copilot", color = Color(0xFFF8FAFC), fontSize = 16.sp, fontWeight = FontWeight.Bold)
            Text(bannerText, color = Color(0xFF34D399), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            quickChips.forEach { chip ->
                AssistChip(
                    onClick = { if (!isBusy) onSendPrompt(chip) },
                    label = { Text(chip, fontSize = 11.sp) }
                )
            }
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 80.dp, max = 240.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            items(turns) { turn ->
                val bg = if (turn.role == "user") Color(0x2634D399) else Color(0x18FFFFFF)
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(bg)
                        .padding(8.dp)
                ) {
                    Text(
                        text = turn.role.uppercase(),
                        color = Color(0xFF94A3B8),
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = turn.text,
                        color = Color(0xFFE2E8F0),
                        fontSize = 12.sp,
                        fontFamily = if (turn.role == "tool") FontFamily.Monospace else FontFamily.Default
                    )
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("scan lan, scan ports 192.168.1.1...", fontSize = 12.sp) }
            )
            Button(
                onClick = {
                    val text = input.trim()
                    if (text.isNotEmpty() && !isBusy) {
                        input = ""
                        onSendPrompt(text)
                    }
                },
                enabled = !isBusy && input.isNotBlank()
            ) {
                Text("Run")
            }
        }
    }
}
