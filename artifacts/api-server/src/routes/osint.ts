import { Router, type IRouter } from "express";
import { db, analysesTable } from "@workspace/db";
import { desc } from "drizzle-orm";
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
} from "@workspace/api-zod";
import { analyzeDomain } from "../lib/osint";
import dns from "node:dns/promises";

const router: IRouter = Router();

function isValidDomain(domain: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9-_.]{1,253}[a-zA-Z0-9]$/.test(domain) && domain.includes(".");
}

router.post("/osint/analyze", async (req, res): Promise<void> => {
  const parsed = AnalyzeDomainBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "validation_error", message: parsed.error.message });
    return;
  }

  const { domain } = parsed.data;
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

  const { domain } = parsed.data;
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

  const { domain } = parsed.data;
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

  const { domain } = parsed.data;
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

router.get("/osint/history", async (req, res): Promise<void> => {
  try {
    const rows = await db
      .select({
        id: analysesTable.id,
        domain: analysesTable.domain,
        analyzedAt: analysesTable.analyzedAt,
        riskLevel: analysesTable.riskLevel,
        overallScore: analysesTable.overallScore,
      })
      .from(analysesTable)
      .orderBy(desc(analysesTable.analyzedAt))
      .limit(20);

    const items = rows.map(r => ({
      id: r.id,
      domain: r.domain,
      analyzedAt: r.analyzedAt.toISOString(),
      riskLevel: r.riskLevel,
      overallScore: r.overallScore,
    }));

    res.json(GetAnalysisHistoryResponse.parse({ items, total: items.length }));
  } catch (err) {
    req.log.error({ err }, "Failed to fetch history");
    res.json(GetAnalysisHistoryResponse.parse({ items: [], total: 0 }));
  }
});

export default router;
