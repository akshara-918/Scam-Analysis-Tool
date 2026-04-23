import { Router } from "express";
import { randomUUID } from "crypto";
import { openai } from "@workspace/integrations-openai-ai-server";
import {
  AnalyzeMessageBody,
} from "@workspace/api-zod";
import { db } from "@workspace/db";
import { conversations, messages } from "@workspace/db";

const scamRouter = Router();

interface AnalysisRecord {
  id: string;
  message: string;
  classification: "safe" | "suspicious" | "scam";
  dangerScore: number;
  explanation: string;
  scamIndicators: string[];
  scamType: string;
  consequenceSimulation: string;
  actionSteps: string[];
  analyzedAt: Date;
}

const analysisHistory: AnalysisRecord[] = [];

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

  const { message, mode } = parsed.data;
  const stylePrompt = getStylePrompt(mode);

  const prompt = `You are TrustGuard AI+, an advanced AI Scam Detection Assistant for Indian users. Millions of Indians receive scam messages on WhatsApp, SMS, and email daily.

${stylePrompt}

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
    
    let parsed_result: Omit<AnalysisRecord, "id" | "message" | "analyzedAt">;
    try {
      parsed_result = JSON.parse(content);
    } catch {
      const jsonMatch = content.match(/\{[\s\S]*\}/);
      if (!jsonMatch) {
        throw new Error("Could not parse AI response as JSON");
      }
      parsed_result = JSON.parse(jsonMatch[0]);
    }

    const record: AnalysisRecord = {
      id: randomUUID(),
      message,
      classification: parsed_result.classification,
      dangerScore: parsed_result.dangerScore,
      explanation: parsed_result.explanation,
      scamIndicators: parsed_result.scamIndicators ?? [],
      scamType: parsed_result.scamType ?? "Unknown",
      consequenceSimulation: parsed_result.consequenceSimulation ?? "",
      actionSteps: parsed_result.actionSteps ?? [],
      analyzedAt: new Date(),
    };

    analysisHistory.unshift(record);
    if (analysisHistory.length > 50) {
      analysisHistory.pop();
    }

    res.json({
      id: record.id,
      classification: record.classification,
      dangerScore: record.dangerScore,
      explanation: record.explanation,
      scamIndicators: record.scamIndicators,
      scamType: record.scamType,
      consequenceSimulation: record.consequenceSimulation,
      actionSteps: record.actionSteps,
      analyzedAt: record.analyzedAt.toISOString(),
    });
  } catch (error) {
    req.log?.error({ error }, "Failed to analyze message");
    res.status(500).json({ error: "Failed to analyze message" });
  }
});

scamRouter.get("/scam/history", (_req, res) => {
  const history = analysisHistory.slice(0, 20).map((r) => ({
    id: r.id,
    messagePreview: r.message.length > 80 ? r.message.substring(0, 80) + "..." : r.message,
    classification: r.classification,
    dangerScore: r.dangerScore,
    scamType: r.scamType,
    analyzedAt: r.analyzedAt.toISOString(),
  }));

  res.json(history);
});

export default scamRouter;
