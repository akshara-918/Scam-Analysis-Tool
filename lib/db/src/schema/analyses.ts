import { pgTable, text, integer, timestamp } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod/v4";

export const analyses = pgTable("analyses", {
  id: text("id").primaryKey(),
  message: text("message").notNull(),
  classification: text("classification", { enum: ["safe", "suspicious", "scam"] }).notNull(),
  dangerScore: integer("danger_score").notNull(),
  explanation: text("explanation").notNull(),
  scamIndicators: text("scam_indicators").array().notNull().default([]),
  scamType: text("scam_type").notNull(),
  consequenceSimulation: text("consequence_simulation").notNull(),
  actionSteps: text("action_steps").array().notNull().default([]),
  analyzedAt: timestamp("analyzed_at", { withTimezone: true }).defaultNow().notNull(),
});

export const insertAnalysisSchema = createInsertSchema(analyses).omit({
  analyzedAt: true,
});

export type Analysis = typeof analyses.$inferSelect;
export type InsertAnalysis = z.infer<typeof insertAnalysisSchema>;
