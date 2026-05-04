import { pgTable, serial, integer, text, jsonb, timestamp, boolean } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod/v4";

export const scanAlertsTable = pgTable("scan_alerts", {
  id: serial("id").primaryKey(),
  scheduledScanId: integer("scheduled_scan_id").notNull(),
  domain: text("domain").notNull(),
  analysisIdNew: integer("analysis_id_new").notNull(),
  analysisIdPrev: integer("analysis_id_prev"),
  scoreDelta: integer("score_delta").notNull().default(0),
  newCves: jsonb("new_cves").notNull().default([]),
  newPorts: jsonb("new_ports").notNull().default([]),
  removedPorts: jsonb("removed_ports").notNull().default([]),
  newSubdomains: jsonb("new_subdomains").notNull().default([]),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  seen: boolean("seen").notNull().default(false),
});

export const insertScanAlertSchema = createInsertSchema(scanAlertsTable).omit({
  id: true,
  createdAt: true,
});
export type InsertScanAlert = z.infer<typeof insertScanAlertSchema>;
export type ScanAlert = typeof scanAlertsTable.$inferSelect;
