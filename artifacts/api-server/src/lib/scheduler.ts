import { db, analysesTable, scheduledScansTable, scanAlertsTable } from "@workspace/db";
import { desc, eq, lte } from "drizzle-orm";
import { analyzeDomain } from "./osint";
import { logger } from "./logger";

async function runDueScans(): Promise<void> {
  const now = new Date();
  let due: Array<{ id: number; domain: string; frequency: string }> = [];

  try {
    due = await db
      .select({ id: scheduledScansTable.id, domain: scheduledScansTable.domain, frequency: scheduledScansTable.frequency })
      .from(scheduledScansTable)
      .where(lte(scheduledScansTable.nextRunAt, now));
  } catch (err) {
    logger.error({ err }, "Scheduler: failed to query due scans");
    return;
  }

  for (const schedule of due) {
    logger.info({ domain: schedule.domain, scheduleId: schedule.id }, "Scheduler: starting scheduled scan");

    try {
      // Find the previous analysis for diffing
      const prevRows = await db
        .select({ id: analysesTable.id, overallScore: analysesTable.overallScore, reportData: analysesTable.reportData })
        .from(analysesTable)
        .where(eq(analysesTable.domain, schedule.domain))
        .orderBy(desc(analysesTable.analyzedAt))
        .limit(1);
      const prev = prevRows[0] ?? null;

      // Run the analysis
      const report = await analyzeDomain(schedule.domain);

      // Save the new analysis
      const [newRow] = await db.insert(analysesTable).values({
        domain: report.domain,
        riskLevel: report.riskScore.level,
        overallScore: report.riskScore.overall,
        reportData: report as unknown as Record<string, unknown>,
      }).returning();

      // Compute diff for alert
      const scoreDelta = prev ? report.riskScore.overall - prev.overallScore : 0;

      const prevReport = prev?.reportData as Record<string, unknown> | null;
      const prevPorts = new Set<string>(
        Array.isArray(prevReport?.openPorts)
          ? (prevReport.openPorts as Array<{ port: number; service: string }>).map(p => `${p.port}/${p.service.toUpperCase()}`)
          : []
      );
      const newPorts = new Set<string>(report.openPorts.map(p => `${p.port}/${p.service.toUpperCase()}`));
      const prevCves  = new Set<string>(Array.isArray(prevReport?.vulns) ? prevReport.vulns as string[] : []);
      const newCves   = new Set<string>(report.vulns ?? []);
      const prevSubs  = new Set<string>(
        Array.isArray(prevReport?.subdomains)
          ? (prevReport.subdomains as Array<{ name: string }>).map(s => s.name)
          : []
      );
      const newSubs = new Set<string>(report.subdomains.map(s => s.name));

      const addedPorts    = [...newPorts].filter(p => !prevPorts.has(p));
      const removedPorts  = [...prevPorts].filter(p => !newPorts.has(p));
      const addedCves     = [...newCves].filter(c => !prevCves.has(c));
      const addedSubs     = [...newSubs].filter(s => !prevSubs.has(s));

      const hasChanges = scoreDelta !== 0 || addedCves.length || addedPorts.length || removedPorts.length || addedSubs.length;

      if (hasChanges || !prev) {
        await db.insert(scanAlertsTable).values({
          scheduledScanId: schedule.id,
          domain: schedule.domain,
          analysisIdNew: newRow.id,
          analysisIdPrev: prev?.id ?? null,
          scoreDelta,
          newCves: addedCves,
          newPorts: addedPorts,
          removedPorts,
          newSubdomains: addedSubs,
          seen: false,
        });
        logger.info({ domain: schedule.domain, scoreDelta, addedCves, addedPorts }, "Scheduler: alert created");
      }

      // Update schedule timestamps
      const nextMs = schedule.frequency === "weekly" ? 7 * 86400_000 : 86400_000;
      await db.update(scheduledScansTable).set({
        lastRunAt: now,
        nextRunAt: new Date(Date.now() + nextMs),
      }).where(eq(scheduledScansTable.id, schedule.id));

      logger.info({ domain: schedule.domain }, "Scheduler: scheduled scan complete");
    } catch (err) {
      logger.error({ err, domain: schedule.domain }, "Scheduler: scan failed");
    }
  }
}

export function startScheduler(): void {
  // Run immediately on startup to catch any overdue scans
  void runDueScans();
  // Then check every 5 minutes
  setInterval(() => { void runDueScans(); }, 5 * 60 * 1000);
  logger.info("Scheduler: started (5-minute interval)");
}
