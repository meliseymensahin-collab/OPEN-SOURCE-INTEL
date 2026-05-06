import { Router, type IRouter } from "express";
import { db, analysesTable, scheduledScansTable, scanAlertsTable } from "@workspace/db";
import { desc, eq, and, lte, count } from "drizzle-orm";
import {
  AnalyzeDomainBody,
  AnalyzeDomainResponse,
  GetSubdomainsBody,
  GetSubdomainsResponse,
  GetDnsRecordsBody,
  GetDnsRecordsResponse,
  GetIpInfoBody,
  GetIpInfoResponse,
  GetAnalysisHistoryResponse,
  GetCveDetailResponse,
  GetAnalysisByIdResponse,
  ListSchedulesResponse,
  CreateScheduleBody,
  DeleteScheduleResponse,
  ListAlertsResponse,
  MarkAlertSeenResponse,
} from "@workspace/api-zod";
import { analyzeDomain } from "../lib/osint";
import dns from "node:dns/promises";

const router: IRouter = Router();

const TURKISH_MAP: Record<string, string> = {
  "ğ": "g", "ş": "s", "ı": "i", "ç": "c", "ö": "o", "ü": "u",
  "â": "a", "î": "i", "û": "u", "é": "e", "è": "e", "ñ": "n",
};

function normalizeDomain(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
  // Transliterate Turkish/accented chars to ASCII equivalents
  const transliterated = cleaned.replace(/[^\x00-\x7F]/g, (ch) => TURKISH_MAP[ch] ?? "");
  return transliterated || cleaned;
}

function isValidDomain(domain: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9-_.]{1,253}[a-zA-Z0-9]$/.test(domain) && domain.includes(".");
}

async function sendScanReportEmail(opts: { to: string; report: Awaited<ReturnType<typeof analyzeDomain>> }): Promise<void> {
  const apiKey = process.env.RESEND_API_KEY;
  if (!apiKey) return;
  const { to, report } = opts;
  const level = report.riskScore.level.toUpperCase();
  const score = report.riskScore.overall;
  const levelColor = level === "CRITICAL" || level === "HIGH" ? "#ef4444" : level === "MEDIUM" ? "#f59e0b" : "#22c55e";
  const cves = (report.vulns ?? []).slice(0, 10).join(", ") || "None detected";
  const ports = report.openPorts.map(p => `${p.port}${p.service ? ` (${p.service})` : ""}`).join(", ") || "None";
  const subs = report.subdomains.slice(0, 8).map(s => s.name).join(", ") || "None";
  const hasCves = (report.vulns ?? []).length > 0;
  const html = `
    <div style="font-family:monospace;background:#1a0a14;color:#f0c0d8;padding:24px;border-radius:8px;max-width:600px">
      <h2 style="color:#e060a0;margin-top:0">🔍 OSINT Scan Report — ${report.domain}</h2>
      <table style="width:100%;border-collapse:collapse;margin-bottom:16px">
        <tr><td style="padding:6px 0;color:#c080a0">Risk Level</td>
            <td style="padding:6px 0;font-weight:bold;color:${levelColor}">${level}</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">Risk Score</td>
            <td style="padding:6px 0;font-weight:bold;color:${levelColor}">${score}/100</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">IP Address</td>
            <td style="padding:6px 0">${report.ipAddress ?? "N/A"}</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">Hosting</td>
            <td style="padding:6px 0">${report.hostingType ?? "Unknown"}</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">Country</td>
            <td style="padding:6px 0">${report.country ?? "N/A"}</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">Open Ports</td>
            <td style="padding:6px 0">${ports}</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">CVEs Found</td>
            <td style="padding:6px 0;color:${hasCves ? "#ef4444" : "#22c55e"}">${cves}</td></tr>
        <tr><td style="padding:6px 0;color:#c080a0">Subdomains</td>
            <td style="padding:6px 0">${subs}</td></tr>
      </table>
      <hr style="border-color:#4a1a30;margin:16px 0"/>
      <p style="color:#805060;font-size:11px;margin:0">OSINT Domain Analyzer — automated scan report</p>
    </div>`;
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: "OSINT Reports <onboarding@resend.dev>", to, subject: `🔍 OSINT Report: ${report.domain} — Risk ${level} (${score}/100)`, html }),
  });
  if (!res.ok) throw new Error(`Resend API error: ${res.status}`);
}

router.post("/osint/analyze", async (req, res): Promise<void> => {
  const parsed = AnalyzeDomainBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "validation_error", message: parsed.error.message });
    return;
  }

  const { email } = parsed.data;
  const domain = normalizeDomain(parsed.data.domain);
  if (!isValidDomain(domain)) {
    res.status(400).json({ error: "invalid_domain", message: "Please provide a valid domain name." });
    return;
  }

  req.log.info({ domain }, "Starting domain analysis");

  try {
    const report = await analyzeDomain(domain);

    // Save to history
    try {
      await db.insert(analysesTable).values({
        domain: report.domain,
        riskLevel: report.riskScore.level,
        overallScore: report.riskScore.overall,
        reportData: report as unknown as Record<string, unknown>,
      });
    } catch (dbErr) {
      req.log.warn({ dbErr }, "Failed to save analysis to history");
    }

    // Send email report — use provided email or fall back to NOTIFICATION_EMAIL env var
    const emailTo = (email && email.trim()) || (process.env.NOTIFICATION_EMAIL && process.env.NOTIFICATION_EMAIL.trim()) || null;
    req.log.info({ emailTo, hasApiKey: !!process.env.RESEND_API_KEY }, "Email decision after scan");
    if (emailTo) {
      sendScanReportEmail({ to: emailTo, report })
        .then(() => req.log.info({ emailTo }, "Scan report email sent OK"))
        .catch(err => req.log.warn({ err, emailTo }, "Failed to send scan report email"));
    }

    res.json(AnalyzeDomainResponse.parse(report));
  } catch (err) {
    req.log.error({ err, domain }, "Domain analysis failed");
    res.status(500).json({ error: "analysis_failed", message: "Failed to analyze domain. Please try again." });
  }
});

router.post("/osint/subdomains", async (req, res): Promise<void> => {
  const parsed = GetSubdomainsBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "validation_error", message: parsed.error.message });
    return;
  }

  const domain = normalizeDomain(parsed.data.domain);
  if (!isValidDomain(domain)) {
    res.status(400).json({ error: "invalid_domain", message: "Please provide a valid domain name." });
    return;
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let subdomains: Array<{ name: string; source: string; firstSeen?: string; ip?: string }> = [];

    try {
      const crtRes = await fetch(`https://crt.sh/?q=%.${domain}&output=json`, { signal: controller.signal });
      if (crtRes.ok) {
        const data = await crtRes.json() as Array<{ name_value: string; not_before?: string }>;
        if (Array.isArray(data)) {
          const seen = new Set<string>();
          for (const entry of data) {
            const names = entry.name_value.split("\n");
            for (const name of names) {
              const clean = name.trim().replace(/^\*\./, "");
              if (clean && !seen.has(clean) && clean !== domain && clean.endsWith(domain)) {
                seen.add(clean);
                subdomains.push({ name: clean, source: "crt.sh", firstSeen: entry.not_before?.split(" ")[0] });
              }
            }
          }
        }
      }
    } finally {
      clearTimeout(timer);
    }

    res.json(GetSubdomainsResponse.parse({ domain, subdomains: subdomains.slice(0, 50), total: subdomains.length }));
  } catch (err) {
    req.log.error({ err, domain }, "Subdomain lookup failed");
    res.json(GetSubdomainsResponse.parse({ domain, subdomains: [], total: 0 }));
  }
});

router.post("/osint/dns", async (req, res): Promise<void> => {
  const parsed = GetDnsRecordsBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "validation_error", message: parsed.error.message });
    return;
  }

  const domain = normalizeDomain(parsed.data.domain);
  if (!isValidDomain(domain)) {
    res.status(400).json({ error: "invalid_domain", message: "Please provide a valid domain name." });
    return;
  }

  try {
    const records: Array<{ type: string; value: string; ttl?: number }> = [];

    const resolvers = [
      dns.resolve4(domain).then(r => r.map(ip => ({ type: "A", value: ip }))).catch(() => []),
      dns.resolve6(domain).then(r => r.map(ip => ({ type: "AAAA", value: ip }))).catch(() => []),
      dns.resolveMx(domain).then(r => r.map(mx => ({ type: "MX", value: `${mx.priority} ${mx.exchange}` }))).catch(() => []),
      dns.resolveNs(domain).then(r => r.map(ns => ({ type: "NS", value: ns }))).catch(() => []),
      dns.resolveTxt(domain).then(r => r.map(txt => ({ type: "TXT", value: txt.join("") }))).catch(() => []),
      dns.resolveTxt(`_dmarc.${domain}`).then(r => r.map(txt => ({ type: "DMARC", value: txt.join("") }))).catch(() => []),
    ];

    const results = await Promise.all(resolvers);
    for (const group of results) records.push(...group);

    const spfRecord = records.find(r => r.type === "TXT" && r.value.toLowerCase().startsWith("v=spf1"));
    const securityChecks = [
      {
        name: "SPF",
        status: spfRecord ? "pass" as const : "fail" as const,
        description: spfRecord ? "SPF record present." : "No SPF record found.",
        riskLevel: spfRecord ? "low" as const : "high" as const,
      },
      {
        name: "DMARC",
        status: records.some(r => r.type === "DMARC") ? "pass" as const : "fail" as const,
        description: records.some(r => r.type === "DMARC") ? "DMARC record present." : "No DMARC record found.",
        riskLevel: records.some(r => r.type === "DMARC") ? "low" as const : "high" as const,
      },
    ];

    res.json(GetDnsRecordsResponse.parse({ domain, records, securityChecks }));
  } catch (err) {
    req.log.error({ err, domain }, "DNS lookup failed");
    res.json(GetDnsRecordsResponse.parse({ domain, records: [], securityChecks: [] }));
  }
});

router.post("/osint/ip-info", async (req, res): Promise<void> => {
  const parsed = GetIpInfoBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "validation_error", message: parsed.error.message });
    return;
  }

  const domain = normalizeDomain(parsed.data.domain);
  if (!isValidDomain(domain)) {
    res.status(400).json({ error: "invalid_domain", message: "Please provide a valid domain name." });
    return;
  }

  try {
    let ipAddress: string | undefined;
    try {
      const ips = await dns.resolve4(domain);
      ipAddress = ips[0];
    } catch {}

    if (!ipAddress) {
      res.json(GetIpInfoResponse.parse({ domain, ipAddress: "Unresolvable" }));
      return;
    }

    const ipRes = await fetch(`https://ipapi.co/${ipAddress}/json/`);
    if (!ipRes.ok) {
      res.json(GetIpInfoResponse.parse({ domain, ipAddress }));
      return;
    }
    const data = await ipRes.json() as Record<string, unknown>;

    res.json(GetIpInfoResponse.parse({
      domain,
      ipAddress,
      asn: typeof data.asn === "string" ? data.asn : undefined,
      asnOrg: typeof data.org === "string" ? data.org : undefined,
      country: typeof data.country_name === "string" ? data.country_name : undefined,
      city: typeof data.city === "string" ? data.city : undefined,
      isp: typeof data.org === "string" ? data.org : undefined,
      latitude: typeof data.latitude === "number" ? data.latitude : undefined,
      longitude: typeof data.longitude === "number" ? data.longitude : undefined,
    }));
  } catch (err) {
    req.log.error({ err, domain }, "IP info lookup failed");
    res.status(500).json({ error: "lookup_failed", message: "Failed to retrieve IP info." });
  }
});

router.get("/osint/cve/:cveId", async (req, res): Promise<void> => {
  const { cveId } = req.params;
  if (!cveId || !/^CVE-\d{4}-\d+$/i.test(cveId)) {
    res.status(400).json({ error: "invalid_cve_id", message: "Invalid CVE ID format." });
    return;
  }

  try {
    const nvdRes = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId.toUpperCase())}`,
      { signal: AbortSignal.timeout(10000) }
    );

    if (!nvdRes.ok) {
      res.status(502).json({ error: "nvd_error", message: "NVD API returned an error." });
      return;
    }

    const data = await nvdRes.json() as {
      totalResults?: number;
      vulnerabilities?: Array<{
        cve: {
          id: string;
          published?: string;
          lastModified?: string;
          descriptions?: Array<{ lang: string; value: string }>;
          references?: Array<{ url: string }>;
          metrics?: {
            cvssMetricV31?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
            cvssMetricV30?: Array<{ cvssData: { baseScore: number; baseSeverity: string } }>;
            cvssMetricV2?: Array<{ cvssData: { baseScore: number }; baseSeverity?: string }>;
          };
        };
      }>;
    };

    if (!data.totalResults || !data.vulnerabilities?.length) {
      res.status(404).json({ error: "not_found", message: `CVE ${cveId} not found in NVD.` });
      return;
    }

    const cve = data.vulnerabilities[0].cve;
    const enDesc = cve.descriptions?.find(d => d.lang === "en")?.value ?? "No description available.";

    let cvssScore: number | undefined;
    let cvssVersion: string | undefined;
    let severity: string | undefined;

    const v31 = cve.metrics?.cvssMetricV31?.[0];
    const v30 = cve.metrics?.cvssMetricV30?.[0];
    const v2 = cve.metrics?.cvssMetricV2?.[0];

    if (v31) {
      cvssScore = v31.cvssData.baseScore;
      cvssVersion = "3.1";
      severity = v31.cvssData.baseSeverity;
    } else if (v30) {
      cvssScore = v30.cvssData.baseScore;
      cvssVersion = "3.0";
      severity = v30.cvssData.baseSeverity;
    } else if (v2) {
      cvssScore = v2.cvssData.baseScore;
      cvssVersion = "2.0";
      severity = v2.baseSeverity;
    }

    const refs = (cve.references ?? []).slice(0, 10).map(r => r.url);

    res.json(GetCveDetailResponse.parse({
      id: cve.id,
      description: enDesc,
      cvssScore,
      cvssVersion,
      severity,
      publishedDate: cve.published,
      lastModifiedDate: cve.lastModified,
      references: refs,
    }));
  } catch (err) {
    req.log.error({ err, cveId }, "CVE lookup failed");
    res.status(500).json({ error: "lookup_failed", message: "Failed to retrieve CVE details." });
  }
});

router.get("/osint/history/:id", async (req, res): Promise<void> => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    res.status(400).json({ error: "invalid_id", message: "ID must be a number." });
    return;
  }
  try {
    const rows = await db
      .select()
      .from(analysesTable)
      .where(eq(analysesTable.id, id))
      .limit(1);
    if (!rows.length) {
      res.status(404).json({ error: "not_found", message: "Analysis not found." });
      return;
    }
    res.json(GetAnalysisByIdResponse.parse(rows[0].reportData));
  } catch (err) {
    req.log.error({ err, id }, "Failed to fetch analysis by id");
    res.status(500).json({ error: "fetch_failed", message: "Failed to retrieve analysis." });
  }
});

router.get("/osint/history", async (req, res): Promise<void> => {
  try {
    const [rows, [{ total }]] = await Promise.all([
      db.select({
        id: analysesTable.id,
        domain: analysesTable.domain,
        analyzedAt: analysesTable.analyzedAt,
        riskLevel: analysesTable.riskLevel,
        overallScore: analysesTable.overallScore,
      })
      .from(analysesTable)
      .orderBy(desc(analysesTable.analyzedAt))
      .limit(20),
      db.select({ total: count() }).from(analysesTable),
    ]);

    const items = rows.map(r => ({
      id: r.id,
      domain: r.domain,
      analyzedAt: r.analyzedAt.toISOString(),
      riskLevel: r.riskLevel,
      overallScore: r.overallScore,
    }));

    res.json(GetAnalysisHistoryResponse.parse({ items, total }));
  } catch (err) {
    req.log.error({ err }, "Failed to fetch history");
    res.json(GetAnalysisHistoryResponse.parse({ items: [], total: 0 }));
  }
});

// ── Schedules ─────────────────────────────────────────────────────────────────

router.get("/osint/schedules", async (req, res): Promise<void> => {
  try {
    const rows = await db.select().from(scheduledScansTable).orderBy(desc(scheduledScansTable.createdAt));
    const items = rows.map(r => ({
      id: r.id,
      domain: r.domain,
      frequency: r.frequency,
      email: r.email ?? null,
      createdAt: r.createdAt.toISOString(),
      lastRunAt: r.lastRunAt?.toISOString() ?? null,
      nextRunAt: r.nextRunAt.toISOString(),
    }));
    res.json(ListSchedulesResponse.parse({ items, total: items.length }));
  } catch (err) {
    req.log.error({ err }, "Failed to list schedules");
    res.json(ListSchedulesResponse.parse({ items: [], total: 0 }));
  }
});

router.post("/osint/schedules", async (req, res): Promise<void> => {
  const parsed = CreateScheduleBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "validation_error", message: parsed.error.message });
    return;
  }
  const { domain, frequency, email } = parsed.data;
  if (!isValidDomain(domain)) {
    res.status(400).json({ error: "invalid_domain", message: "Please provide a valid domain name." });
    return;
  }
  const nextRunAt = new Date(Date.now() + (frequency === "weekly" ? 7 * 86400_000 : 86400_000));
  try {
    const [row] = await db.insert(scheduledScansTable).values({ domain, frequency, email: email ?? null, nextRunAt }).returning();
    res.status(201).json({
      id: row.id,
      domain: row.domain,
      frequency: row.frequency,
      email: row.email ?? null,
      createdAt: row.createdAt.toISOString(),
      lastRunAt: null,
      nextRunAt: row.nextRunAt.toISOString(),
    });
  } catch (err) {
    req.log.error({ err }, "Failed to create schedule");
    res.status(500).json({ error: "create_failed", message: "Failed to create schedule." });
  }
});

router.delete("/osint/schedules/:id", async (req, res): Promise<void> => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    res.status(400).json({ error: "invalid_id", message: "ID must be a number." });
    return;
  }
  try {
    const deleted = await db.delete(scheduledScansTable).where(eq(scheduledScansTable.id, id)).returning();
    if (!deleted.length) {
      res.status(404).json({ error: "not_found", message: "Schedule not found." });
      return;
    }
    res.json(DeleteScheduleResponse.parse({ success: true }));
  } catch (err) {
    req.log.error({ err }, "Failed to delete schedule");
    res.status(500).json({ error: "delete_failed", message: "Failed to delete schedule." });
  }
});

// ── Alerts ────────────────────────────────────────────────────────────────────

router.get("/osint/alerts", async (req, res): Promise<void> => {
  const unseenOnly = req.query.unseenOnly === "true";
  try {
    const conditions = unseenOnly ? [eq(scanAlertsTable.seen, false)] : [];
    const rows = await db
      .select()
      .from(scanAlertsTable)
      .where(conditions.length ? and(...conditions) : undefined)
      .orderBy(desc(scanAlertsTable.createdAt))
      .limit(50);

    const allRows = await db.select({ id: scanAlertsTable.id }).from(scanAlertsTable).where(eq(scanAlertsTable.seen, false));
    const unseenCount = allRows.length;

    const items = rows.map(r => ({
      id: r.id,
      scheduledScanId: r.scheduledScanId,
      domain: r.domain,
      analysisIdNew: r.analysisIdNew,
      analysisIdPrev: r.analysisIdPrev ?? null,
      scoreDelta: r.scoreDelta,
      newCves: Array.isArray(r.newCves) ? r.newCves as string[] : [],
      newPorts: Array.isArray(r.newPorts) ? r.newPorts as string[] : [],
      removedPorts: Array.isArray(r.removedPorts) ? r.removedPorts as string[] : [],
      newSubdomains: Array.isArray(r.newSubdomains) ? r.newSubdomains as string[] : [],
      createdAt: r.createdAt.toISOString(),
      seen: r.seen,
    }));

    res.json(ListAlertsResponse.parse({ items, total: items.length, unseenCount }));
  } catch (err) {
    req.log.error({ err }, "Failed to list alerts");
    res.json(ListAlertsResponse.parse({ items: [], total: 0, unseenCount: 0 }));
  }
});

router.post("/osint/alerts/:id/seen", async (req, res): Promise<void> => {
  const id = parseInt(req.params.id, 10);
  if (isNaN(id)) {
    res.status(400).json({ error: "invalid_id", message: "ID must be a number." });
    return;
  }
  try {
    await db.update(scanAlertsTable).set({ seen: true }).where(eq(scanAlertsTable.id, id));
    res.json(MarkAlertSeenResponse.parse({ success: true }));
  } catch (err) {
    req.log.error({ err }, "Failed to mark alert seen");
    res.status(500).json({ error: "update_failed", message: "Failed to mark alert seen." });
  }
});

export default router;
