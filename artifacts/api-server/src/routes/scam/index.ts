import { Router } from "express";
import { randomUUID } from "crypto";
import { openai } from "@workspace/integrations-openai-ai-server";
import {
  AnalyzeMessageBody,
} from "@workspace/api-zod";
import { db } from "@workspace/db";
import { analyses } from "@workspace/db";
import { desc, eq, sql } from "drizzle-orm";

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

function getLanguageInstruction(language?: string): string {
  switch (language) {
    case "hindi":
      return `IMPORTANT: Respond entirely in Hindi (Devanagari script). All text fields — explanation, scamIndicators, scamType, consequenceSimulation, and actionSteps — must be written in Hindi. Use simple, everyday Hindi that common people can understand.`;
    case "tamil":
      return `IMPORTANT: Respond entirely in Tamil script. All text fields — explanation, scamIndicators, scamType, consequenceSimulation, and actionSteps — must be written in Tamil. Use simple, everyday Tamil that common people can understand.`;
    case "telugu":
      return `IMPORTANT: Respond entirely in Telugu script. All text fields — explanation, scamIndicators, scamType, consequenceSimulation, and actionSteps — must be written in Telugu. Use simple, everyday Telugu that common people can understand.`;
    case "bengali":
      return `IMPORTANT: Respond entirely in Bengali (Bangla script). All text fields — explanation, scamIndicators, scamType, consequenceSimulation, and actionSteps — must be written in Bengali. Use simple, everyday Bengali that common people can understand.`;
    default:
      return `Respond in English.`;
  }
}

function buildAnalysisPrompt(message: string, mode: string, language?: string): string {
  const stylePrompt = getStylePrompt(mode);
  const languageInstruction = getLanguageInstruction(language);

  return `You are TrustGuard AI+, an advanced AI Scam Detection Assistant for Indian users. Millions of Indians receive scam messages on WhatsApp, SMS, and email daily.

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
}

async function parseAndSaveResult(content: string, message: string) {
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
  return inserted;
}

scamRouter.post("/scam/analyze", async (req, res) => {
  const parsed = AnalyzeMessageBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Invalid request body", details: parsed.error.errors });
    return;
  }

  const { message, mode, language } = parsed.data;
  const prompt = buildAnalysisPrompt(message, mode, language);

  try {
    const response = await openai.chat.completions.create({
      model: "gpt-5-mini",
      max_completion_tokens: 2048,
      messages: [{ role: "user", content: prompt }],
    });

    const content = response.choices[0]?.message?.content ?? "{}";
    const inserted = await parseAndSaveResult(content, message);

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

scamRouter.post("/scam/analyze-image", async (req, res) => {
  const { imageBase64, mimeType, mode, language } = req.body;

  if (!imageBase64 || !mimeType || !mode) {
    res.status(400).json({ error: "Missing required fields: imageBase64, mimeType, mode" });
    return;
  }

  const stylePrompt = getStylePrompt(mode);
  const languageInstruction = getLanguageInstruction(language);

  const visionPrompt = `You are TrustGuard AI+, an AI scam detection assistant for Indian users.

${stylePrompt}

${languageInstruction}

The image above contains a screenshot of a message (WhatsApp, SMS, email, or other). 

First, read all the text visible in the image carefully. Then analyze it for scam indicators.

Respond with ONLY a valid JSON object (no markdown, no code blocks, just raw JSON):

{
  "extractedText": "<the full text you read from the image>",
  "classification": "safe" | "suspicious" | "scam",
  "dangerScore": <integer 0-100>,
  "explanation": "<clear explanation>",
  "scamIndicators": ["<indicator 1>", "<indicator 2>", ...],
  "scamType": "<type: e.g. UPI Fraud, Job Scam, Lottery Scam, Bank Phishing, OTP Fraud, KYC Scam, Fake Prize, Investment Fraud, Safe Message, etc.>",
  "consequenceSimulation": "<what may happen if the user trusts this>",
  "actionSteps": ["<action 1>", "<action 2>", "<action 3>"]
}

Rules:
- dangerScore: 0-20 = Safe, 21-50 = Suspicious, 51-100 = Scam
- classification must match dangerScore range
- scamIndicators should be empty array [] if classification is "safe"
- actionSteps must be exactly 3 clear, practical steps
- Be specific to Indian context (UPI, Aadhaar, IRCTC, Jio, SBI, etc.)`;

  try {
    const response = await openai.chat.completions.create({
      model: "gpt-4o-mini",
      max_completion_tokens: 2048,
      messages: [{
        role: "user",
        content: [
          {
            type: "image_url",
            image_url: { url: `data:${mimeType};base64,${imageBase64}` }
          },
          { type: "text", text: visionPrompt }
        ]
      }],
    });

    const content = response.choices[0]?.message?.content ?? "{}";

    let parsed_result: {
      extractedText?: string;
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
      if (!jsonMatch) throw new Error("Could not parse AI response as JSON");
      parsed_result = JSON.parse(jsonMatch[0]);
    }

    const messageText = parsed_result.extractedText || "[Image screenshot analyzed]";

    const record = {
      id: randomUUID(),
      message: messageText,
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
      extractedText: parsed_result.extractedText,
    });
  } catch (error) {
    req.log?.error({ error }, "Failed to analyze image");
    res.status(500).json({ error: "Failed to analyze image" });
  }
});

scamRouter.post("/scam/analyze-url", async (req, res) => {
  const { url, mode, language } = req.body;
  if (!url || typeof url !== "string") {
    res.status(400).json({ error: "URL is required" });
    return;
  }

  const stylePrompt = getStylePrompt(mode || "parent");
  const languageInstruction = getLanguageInstruction(language);

  const prompt = `You are a URL phishing and scam detection expert specializing in Indian cybercrime patterns.

Analyze the following URL/link for phishing, scam, or security risks:
"${url}"

${stylePrompt}
${languageInstruction}

Return ONLY valid JSON (no markdown, no code blocks):
{
  "classification": "safe" | "suspicious" | "scam",
  "dangerScore": <0-100>,
  "explanation": "<detailed explanation of the URL's risk>",
  "scamIndicators": ["<indicator1>", "<indicator2>", ...],
  "scamType": "<URL Phishing | Domain Spoofing | Fake Banking Site | Malware Link | Safe URL | etc.>",
  "consequenceSimulation": "<what may happen if the user visits or shares this URL>",
  "actionSteps": ["<action 1>", "<action 2>", "<action 3>"]
}

URL red flags to examine:
- Domain typosquatting (e.g. sbi-login.xyz instead of sbi.co.in, hdfcbank-update.com instead of hdfcbank.com)
- HTTP instead of HTTPS for banking/payment/government pages
- Suspicious TLDs: .xyz, .tk, .ml, .ga, .cf, .gq, .pw, .top, .click, .loan, .bid, .win
- IP address in URL instead of a proper domain name
- Very long URLs with excessive query parameters
- Lookalike domains for Indian banks: SBI, HDFC, ICICI, PNB, BOI, Axis, Kotak, Canara
- Lookalike domains for Indian services: IRCTC, Paytm, PhonePe, GPay, NPCI, Aadhaar, UAN, EPFO, Jio, Airtel
- Lookalike domains for Indian government: uidai, incometax, gst, epfo, esic, mca21
- Suspicious words in URL path: login, verify, update, kyc, confirm, otp, prize, claim, win, reward, free-gift
- Excessive subdomains designed to mislead: sbi.co.in.malicious.xyz
- Random alphanumeric domain names with no relation to stated purpose

Rules:
- dangerScore: 0-20 = Safe, 21-50 = Suspicious, 51-100 = Scam
- classification must match dangerScore range
- scamIndicators should be empty array [] if classification is "safe"
- actionSteps must be exactly 3 clear, practical steps
- Be specific to Indian context`;

  try {
    const response = await openai.chat.completions.create({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: prompt }],
      temperature: 0.2,
      max_tokens: 800,
    });

    const content = response.choices[0]?.message?.content ?? "{}";
    const record = await parseAndSaveResult(content, `[URL Analysis] ${url}`);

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
    req.log?.error({ error }, "Failed to analyze URL");
    res.status(500).json({ error: "Failed to analyze URL" });
  }
});

scamRouter.get("/scam/stats", async (req, res) => {
  try {
    const [totalResult, byType, byClassification] = await Promise.all([
      db.select({ count: sql<number>`count(*)::int` }).from(analyses),
      db
        .select({
          scamType: analyses.scamType,
          count: sql<number>`count(*)::int`,
        })
        .from(analyses)
        .groupBy(analyses.scamType)
        .orderBy(desc(sql`count(*)`))
        .limit(10),
      db
        .select({
          classification: analyses.classification,
          count: sql<number>`count(*)::int`,
        })
        .from(analyses)
        .groupBy(analyses.classification),
    ]);

    res.json({
      totalAnalyzed: totalResult[0]?.count ?? 0,
      byType,
      byClassification,
    });
  } catch (error) {
    req.log?.error({ error }, "Failed to fetch stats");
    res.status(500).json({ error: "Failed to fetch stats" });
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

scamRouter.get("/scam/history/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const [row] = await db
      .select()
      .from(analyses)
      .where(eq(analyses.id, id))
      .limit(1);

    if (!row) {
      res.status(404).json({ error: "Analysis not found" });
      return;
    }

    res.json({
      id: row.id,
      message: row.message,
      classification: row.classification,
      dangerScore: row.dangerScore,
      explanation: row.explanation,
      scamIndicators: row.scamIndicators,
      scamType: row.scamType,
      consequenceSimulation: row.consequenceSimulation,
      actionSteps: row.actionSteps,
      analyzedAt: row.analyzedAt.toISOString(),
    });
  } catch (error) {
    req.log?.error({ error }, "Failed to fetch analysis detail");
    res.status(500).json({ error: "Failed to fetch analysis detail" });
  }
});

export default scamRouter;
