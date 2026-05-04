import { pgTable, text, serial, timestamp } from "drizzle-orm/pg-core";
import { createInsertSchema } from "drizzle-zod";
import { z } from "zod/v4";

export const scheduledScansTable = pgTable("scheduled_scans", {
  id: serial("id").primaryKey(),
  domain: text("domain").notNull(),
  frequency: text("frequency").notNull().default("daily"),
  email: text("email"),
  createdAt: timestamp("created_at").notNull().defaultNow(),
  lastRunAt: timestamp("last_run_at"),
  nextRunAt: timestamp("next_run_at").notNull(),
});

export const insertScheduledScanSchema = createInsertSchema(scheduledScansTable).omit({
  id: true,
  createdAt: true,
});
export type InsertScheduledScan = z.infer<typeof insertScheduledScanSchema>;
export type ScheduledScan = typeof scheduledScansTable.$inferSelect;
