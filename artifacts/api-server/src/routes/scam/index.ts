import { Router } from "express";
import { randomUUID } from "crypto";
import { openai } from "@workspace/integrations-openai-ai-server";
import {
  AnalyzeMessageBody,
} from "@workspace/api-zod";
import { db } from "@workspace/db";
import { analyses } from "@workspace/db";
import { desc } from "drizzle-orm";

const scamRouter = Router();

function getStylePrompt(mode: string): string {
  if (mode === "parent") {
    return `Explain as if talking to a worried parent or elderly person with no tech knowledge. Use very simple, clear language. Be warm, protective, and direct. Use short sentences.`;
  } else if (mode === "student") {
    return `Explain in an informative, educational tone like a cybersecurity lesson. Use logical reasoning and explain WHY each indicator is a red flag.`;
  } else {
    return `Explain in concise professional language. Focus on risk analysis, attack vectors, and actionable security posture.`;
  }
}

scamRouter.post("/scam/analyze", async (req, res) => {
  const parsed = AnalyzeMessageBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid request body", details: parsed.error.errors });
    return;
  }

  const { message, mode, language } = parsed.data;
  const stylePrompt = getStylePrompt(mode);
  const isHindi = language === "hindi";

  const languageInstruction = isHindi
    ? `IMPORTANT: Respond entirely in Hindi (Devanagari script). All text fields — explanation, scamIndicators, scamType, consequenceSimulation, and actionSteps — must be written in Hindi. Use simple, everyday Hindi that common people can understand.`
    : `Respond in English.`;

  const prompt = `You are TrustGuard AI+, an advanced AI Scam Detection Assistant for Indian users. Millions of Indians receive scam messages on WhatsApp, SMS, and email daily.

${stylePrompt}

${languageInstruction}

Analyze the following message and respond with ONLY a valid JSON object (no markdown, no code blocks, just raw JSON):

{
  "classification": "safe" | "suspicious" | "scam",
  "dangerScore": <integer 0-100, where 0=completely safe, 100=definite scam>,
  "explanation": "<clear explanation in the requested style>",
  "scamIndicators": ["<indicator 1>", "<indicator 2>", ...],
  "scamType": "<type: e.g. UPI Fraud, Job Scam, Lottery Scam, Bank Phishing, OTP Fraud, KYC Scam, Fake Prize, Investment Fraud, Safe Message, etc.>",
  "consequenceSimulation": "<what may happen if the user trusts/acts on this message>",
  "actionSteps": ["<action 1>", "<action 2>", "<action 3>"]
}

Rules:
- dangerScore: 0-20 = Safe, 21-50 = Suspicious, 51-100 = Scam
- classification must match dangerScore range
- scamIndicators should be empty array [] if classification is "safe"
- actionSteps must be exactly 3 clear, practical steps
- For safe messages, explain why it is safe and what makes it trustworthy
- Be specific to Indian context (UPI, Aadhaar, IRCTC, Jio, Airtel, SBI, etc.)

Message to analyze:
"${message}"`;

  try {
    const response = await openai.chat.completions.create({
      model: "gpt-5-mini",
      max_completion_tokens: 2048,
      messages: [{ role: "user", content: prompt }],
    });

    const content = response.choices[0]?.message?.content ?? "{}";
    
    let parsed_result: {
      classification: "safe" | "suspicious" | "scam";
      dangerScore: number;
      explanation: string;
      scamIndicators: string[];
      scamType: string;
      consequenceSimulation: string;
      actionSteps: string[];
    };
    try {
      parsed_result = JSON.parse(content);
    } catch {
      const jsonMatch = content.match(/\{[\s\S]*\}/);
      if (!jsonMatch) {
        throw new Error("Could not parse AI response as JSON");
      }
      parsed_result = JSON.parse(jsonMatch[0]);
    }

    const record = {
      id: randomUUID(),
      message,
      classification: parsed_result.classification,
      dangerScore: parsed_result.dangerScore,
      explanation: parsed_result.explanation,
      scamIndicators: parsed_result.scamIndicators ?? [],
      scamType: parsed_result.scamType ?? "Unknown",
      consequenceSimulation: parsed_result.consequenceSimulation ?? "",
      actionSteps: parsed_result.actionSteps ?? [],
    };

    const [inserted] = await db.insert(analyses).values(record).returning();

    res.json({
      id: inserted.id,
      classification: inserted.classification,
      dangerScore: inserted.dangerScore,
      explanation: inserted.explanation,
      scamIndicators: inserted.scamIndicators,
      scamType: inserted.scamType,
      consequenceSimulation: inserted.consequenceSimulation,
      actionSteps: inserted.actionSteps,
      analyzedAt: inserted.analyzedAt.toISOString(),
    });
  } catch (error) {
    req.log?.error({ error }, "Failed to analyze message");
    res.status(500).json({ error: "Failed to analyze message" });
  }
});

scamRouter.get("/scam/history", async (req, res) => {
  try {
    const rows = await db
      .select()
      .from(analyses)
      .orderBy(desc(analyses.analyzedAt))
      .limit(50);

    const history = rows.map((r) => ({
      id: r.id,
      messagePreview: r.message.length > 80 ? r.message.substring(0, 80) + "..." : r.message,
      classification: r.classification,
      dangerScore: r.dangerScore,
      scamType: r.scamType,
      analyzedAt: r.analyzedAt.toISOString(),
    }));

    res.json(history);
  } catch (error) {
    req.log?.error({ error }, "Failed to fetch analysis history");
    res.status(500).json({ error: "Failed to fetch analysis history" });
  }
});

export default scamRouter;
