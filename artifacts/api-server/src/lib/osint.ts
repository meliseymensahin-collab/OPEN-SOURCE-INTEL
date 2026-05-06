import dns from "node:dns/promises";
import https from "node:https";
import tls from "node:tls";
import { logger } from "./logger";

export interface DnsRecord {
  type: string;
  value: string;
  ttl?: number;
}

export interface Subdomain {
  name: string;
  ip?: string;
  source: string;
  firstSeen?: string;
  status?: "active" | "inactive" | "not_found";
}

export interface TechInfo {
  category: string;
  name: string;
  version?: string;
  confidence?: number;
}

export interface SslInfo {
  issuer: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  grade?: string;
}

export interface SecurityCheck {
  name: string;
  status: "pass" | "fail" | "warning" | "unknown";
  description: string;
  riskLevel: "low" | "medium" | "high" | "critical";
}

export interface RiskScore {
  overall: number;
  level: "low" | "medium" | "high" | "critical";
  breakdown: {
    emailSecurity: number;
    networkSecurity: number;
    sslSecurity: number;
    dnsSecurity: number;
  };
}

export interface HttpSecurityHeader {
  name: string;
  present: boolean;
  value?: string;
  description: string;
  severity: "low" | "medium" | "high";
}

export interface CloudService {
  provider: string;
  service: string;
  evidence: string;
}

export interface EmailBreach {
  email: string;
  breachCount: number;
  breachNames?: string[];
  checked: boolean;
}

export interface ScoreBreakdownItem {
  category: string;
  item: string;
  points: number;
  maxPoints: number;
  status: "pass" | "fail" | "partial";
}

export interface BlacklistResult {
  name: string;
  listed: boolean;
  description: string;
}

export interface GraphNode {
  id: string;
  label: string;
  type: "domain" | "subdomain" | "ip" | "mx" | "ns";
  ip?: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  label?: string;
}

export interface OpenPort {
  port: number;
  service: string;
  risk: "low" | "medium" | "high" | "critical";
  banner?: string;
  product?: string;
  version?: string;
}

export interface DomainReport {
  domain: string;
  analyzedAt: string;
  ipAddress?: string;
  asn?: string;
  asnOrg?: string;
  country?: string;
  city?: string;
  isp?: string;
  hostingType?: string;
  os?: string;
  dnsRecords: DnsRecord[];
  subdomains: Subdomain[];
  technologies: TechInfo[];
  ssl?: SslInfo;
  securityChecks: SecurityCheck[];
  riskScore: RiskScore;
  emailAddresses: string[];
  openPorts: OpenPort[];
  sharedHosting: string[];
  graphNodes: GraphNode[];
  graphEdges: GraphEdge[];
  vulns?: string[];
  shodanTags?: string[];
  screenshotUrl?: string;
  httpSecurityHeaders?: HttpSecurityHeader[];
  cloudInfrastructure?: CloudService[];
  emailBreaches?: EmailBreach[];
  scoreBreakdown?: ScoreBreakdownItem[];
  phoneNumbers?: string[];
  blacklistResults?: BlacklistResult[];
}

// ─── Shodan ──────────────────────────────────────────────────────────────────

interface ShodanService {
  port: number;
  transport?: string;
  product?: string;
  version?: string;
  os?: string;
  banner?: string;
  _shodan?: { module?: string };
  http?: { server?: string; title?: string };
}

interface ShodanHostResult {
  ip_str?: string;
  ports?: number[];
  data?: ShodanService[];
  org?: string;
  isp?: string;
  asn?: string;
  country_name?: string;
  city?: string;
  os?: string;
  vulns?: Record<string, unknown>;
  tags?: string[];
  hostnames?: string[];
}

const PORT_RISK: Record<number, { service: string; risk: OpenPort["risk"] }> = {
  21:    { service: "FTP",        risk: "high"     },
  22:    { service: "SSH",        risk: "medium"   },
  23:    { service: "Telnet",     risk: "critical" },
  25:    { service: "SMTP",       risk: "medium"   },
  53:    { service: "DNS",        risk: "low"      },
  80:    { service: "HTTP",       risk: "low"      },
  110:   { service: "POP3",       risk: "medium"   },
  143:   { service: "IMAP",       risk: "medium"   },
  443:   { service: "HTTPS",      risk: "low"      },
  445:   { service: "SMB",        risk: "critical" },
  993:   { service: "IMAPS",      risk: "low"      },
  995:   { service: "POP3S",      risk: "low"      },
  1433:  { service: "MSSQL",      risk: "critical" },
  3306:  { service: "MySQL",      risk: "critical" },
  3389:  { service: "RDP",        risk: "critical" },
  5432:  { service: "PostgreSQL", risk: "critical" },
  5900:  { service: "VNC",        risk: "critical" },
  6379:  { service: "Redis",      risk: "critical" },
  8080:  { service: "HTTP-Alt",   risk: "medium"   },
  8443:  { service: "HTTPS-Alt",  risk: "medium"   },
  27017: { service: "MongoDB",    risk: "critical" },
  11211: { service: "Memcached",  risk: "critical" },
};

async function queryShodan(ip: string): Promise<ShodanHostResult | null> {
  const key = process.env.SHODAN_API_KEY;
  if (!key) {
    logger.warn("SHODAN_API_KEY not set — skipping Shodan lookup");
    return null;
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    try {
      const res = await fetch(
        `https://api.shodan.io/shodan/host/${ip}?key=${key}`,
        { signal: controller.signal }
      );
      if (!res.ok) {
        logger.warn({ status: res.status, ip }, "Shodan returned non-200");
        return null;
      }
      return await res.json() as ShodanHostResult;
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    logger.warn({ err, ip }, "Shodan query failed");
    return null;
  }
}

function shodanToOpenPorts(shodan: ShodanHostResult): OpenPort[] {
  const ports: OpenPort[] = [];
  const seen = new Set<number>();

  // Use the rich `data` array for banners/products, fall back to plain `ports`
  const services = shodan.data ?? [];

  for (const svc of services) {
    if (seen.has(svc.port)) continue;
    seen.add(svc.port);

    const known = PORT_RISK[svc.port];
    const service =
      svc._shodan?.module ??
      svc.product ??
      known?.service ??
      `Port ${svc.port}`;
    const risk = known?.risk ?? "medium";

    // Pull a meaningful one-line banner excerpt
    let banner = svc.banner?.split("\n")[0]?.trim().slice(0, 120);
    if (!banner && svc.http?.server) banner = `Server: ${svc.http.server}`;

    ports.push({
      port: svc.port,
      service,
      risk,
      banner: banner || undefined,
      product: svc.product || undefined,
      version: svc.version || undefined,
    });
  }

  // Fill in any port numbers that appeared in `ports` but not in `data`
  for (const p of shodan.ports ?? []) {
    if (seen.has(p)) continue;
    seen.add(p);
    const known = PORT_RISK[p];
    ports.push({
      port: p,
      service: known?.service ?? `Port ${p}`,
      risk: known?.risk ?? "medium",
    });
  }

  return ports.sort((a, b) => a.port - b.port);
}

function shodanTechs(shodan: ShodanHostResult): TechInfo[] {
  const techs: TechInfo[] = [];
  const seen = new Set<string>();

  if (shodan.os) {
    techs.push({ category: "Operating System", name: shodan.os, confidence: 90 });
    seen.add("os");
  }

  for (const svc of shodan.data ?? []) {
    // Web server from HTTP banners
    if (svc.http?.server && !seen.has(`ws_${svc.http.server}`)) {
      seen.add(`ws_${svc.http.server}`);
      // Parse "Apache/2.4.41" style strings
      const parts = svc.http.server.split("/");
      techs.push({
        category: "Web Server",
        name: parts[0],
        version: parts[1] ?? undefined,
        confidence: 95,
      });
    }

    // Products reported by Shodan probes
    if (svc.product && !seen.has(`prod_${svc.product}`)) {
      seen.add(`prod_${svc.product}`);
      techs.push({
        category: "Service",
        name: svc.product,
        version: svc.version ?? undefined,
        confidence: 85,
      });
    }
  }

  return techs;
}

function shodanSecurityChecks(
  shodan: ShodanHostResult,
  existingChecks: SecurityCheck[]
): SecurityCheck[] {
  const extra: SecurityCheck[] = [];

  // Vulnerability check
  const vulnCount = Object.keys(shodan.vulns ?? {}).length;
  if (vulnCount > 0) {
    const cves = Object.keys(shodan.vulns ?? {}).slice(0, 5).join(", ");
    extra.push({
      name: "Known CVEs (Shodan)",
      status: "fail",
      description: `Shodan identified ${vulnCount} known vulnerabilit${vulnCount === 1 ? "y" : "ies"}: ${cves}${vulnCount > 5 ? ` (+${vulnCount - 5} more)` : ""}.`,
      riskLevel: "critical",
    });
  } else {
    extra.push({
      name: "Known CVEs (Shodan)",
      status: "pass",
      description: "No known CVEs reported by Shodan for this host.",
      riskLevel: "low",
    });
  }

  // Telnet exposure
  const hasTelnet = (shodan.ports ?? []).includes(23);
  if (hasTelnet) {
    extra.push({
      name: "Telnet Exposure",
      status: "fail",
      description: "Port 23 (Telnet) is open. Telnet transmits credentials in plaintext — replace with SSH immediately.",
      riskLevel: "critical",
    });
  }

  // Database exposure
  const dbPorts = [3306, 5432, 1433, 27017, 6379, 11211];
  const exposedDbs = (shodan.ports ?? []).filter(p => dbPorts.includes(p));
  if (exposedDbs.length > 0) {
    const names = exposedDbs.map(p => PORT_RISK[p]?.service ?? `Port ${p}`).join(", ");
    extra.push({
      name: "Database Port Exposure",
      status: "fail",
      description: `Database services exposed to the internet: ${names}. These should be firewalled immediately.`,
      riskLevel: "critical",
    });
  }

  // RDP exposure
  if ((shodan.ports ?? []).includes(3389)) {
    extra.push({
      name: "RDP Exposure",
      status: "fail",
      description: "Port 3389 (RDP) is publicly accessible. This is a common ransomware entry point.",
      riskLevel: "critical",
    });
  }

  // Self-signed cert tag
  if ((shodan.tags ?? []).includes("self-signed")) {
    extra.push({
      name: "Self-Signed Certificate",
      status: "warning",
      description: "Shodan detected a self-signed SSL certificate on this host — not trusted by browsers.",
      riskLevel: "medium",
    });
  }

  // Replace the old port exposure check with the real one
  const filtered = existingChecks.filter(
    c => c.name !== "Port Exposure" && c.name !== "Exposed Sensitive Ports"
  );

  const criticalPorts = (shodan.ports ?? []).filter(p => PORT_RISK[p]?.risk === "critical");
  const highPorts = (shodan.ports ?? []).filter(p => PORT_RISK[p]?.risk === "high");

  if (criticalPorts.length > 0) {
    const names = criticalPorts.map(p => `${p} (${PORT_RISK[p]?.service})`).join(", ");
    filtered.push({
      name: "Exposed Sensitive Ports",
      status: "fail",
      description: `Critical ports exposed: ${names}`,
      riskLevel: "critical",
    });
  } else if (highPorts.length > 0) {
    const names = highPorts.map(p => `${p} (${PORT_RISK[p]?.service})`).join(", ");
    filtered.push({
      name: "Exposed Sensitive Ports",
      status: "warning",
      description: `Elevated-risk ports open: ${names}`,
      riskLevel: "high",
    });
  } else {
    filtered.push({
      name: "Port Exposure (Shodan)",
      status: "pass",
      description: `${(shodan.ports ?? []).length} ports detected — none flagged as critically dangerous.`,
      riskLevel: "low",
    });
  }

  return [...filtered, ...extra];
}

// ─── Existing helpers ─────────────────────────────────────────────────────────

async function fetchJson(url: string, timeoutMs = 8000): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchWithRetry(url: string, timeoutMs: number, retries = 3): Promise<unknown> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < retries; attempt++) {
    if (attempt > 0) await new Promise(r => setTimeout(r, 1200 * attempt));
    try { return await fetchJson(url, timeoutMs); }
    catch (err) { lastErr = err; }
  }
  throw lastErr;
}

async function fetchSubdomainsFromCrtSh(domain: string): Promise<Subdomain[]> {
  try {
    const data = await fetchWithRetry(
      `https://crt.sh/?q=%.${domain}&output=json&deduplicate=Y`,
      20000, 3
    ) as Array<{name_value: string; not_before?: string}>;
    if (!Array.isArray(data)) return [];
    const seen = new Set<string>();
    const results: Subdomain[] = [];
    for (const entry of data) {
      const names = entry.name_value.split("\n");
      for (const name of names) {
        const clean = name.trim().replace(/^\*\./, "");
        if (clean && !seen.has(clean) && clean !== domain && clean.endsWith(`.${domain}`)) {
          seen.add(clean);
          results.push({
            name: clean,
            source: "crt.sh",
            firstSeen: entry.not_before ? entry.not_before.split(" ")[0] : undefined,
          });
        }
      }
    }
    return results.slice(0, 80);
  } catch (err) {
    logger.warn({ err, domain }, "crt.sh lookup failed");
    return [];
  }
}

async function fetchSubdomainsFromHackerTarget(domain: string): Promise<Subdomain[]> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const res = await fetch(`https://api.hackertarget.com/hostsearch/?q=${domain}`, { signal: controller.signal });
      if (!res.ok) return [];
      const text = await res.text();
      if (text.includes("error") || text.includes("API count exceeded")) return [];
      const seen = new Set<string>();
      const results: Subdomain[] = [];
      for (const line of text.split("\n")) {
        const [name, ip] = line.split(",");
        const clean = (name ?? "").trim();
        if (clean && clean.endsWith(`.${domain}`) && !seen.has(clean)) {
          seen.add(clean);
          results.push({ name: clean, ip: (ip ?? "").trim() || undefined, source: "hackertarget" });
        }
      }
      return results.slice(0, 80);
    } finally { clearTimeout(timer); }
  } catch (err) {
    logger.warn({ err, domain }, "HackerTarget lookup failed");
    return [];
  }
}

async function fetchSubdomainsFromOTX(domain: string): Promise<Subdomain[]> {
  try {
    const data = await fetchJson(
      `https://otx.alienvault.com/api/v1/indicators/domain/${domain}/passive_dns`,
      15000
    ) as { passive_dns?: Array<{ hostname: string }> };
    if (!Array.isArray(data?.passive_dns)) return [];
    const seen = new Set<string>();
    const results: Subdomain[] = [];
    for (const entry of data.passive_dns) {
      const clean = (entry.hostname ?? "").trim().toLowerCase();
      if (clean && clean.endsWith(`.${domain}`) && !seen.has(clean)) {
        seen.add(clean);
        results.push({ name: clean, source: "otx" });
      }
    }
    return results.slice(0, 80);
  } catch (err) {
    logger.warn({ err, domain }, "OTX lookup failed");
    return [];
  }
}

async function fetchSubdomainsFromAnubis(domain: string): Promise<Subdomain[]> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const res = await fetch(`https://jldc.me/anubis/subdomains/${domain}`, { signal: controller.signal });
      if (!res.ok) return [];
      const data = await res.json() as string[];
      if (!Array.isArray(data)) return [];
      const seen = new Set<string>();
      const results: Subdomain[] = [];
      for (const name of data) {
        const clean = (name ?? "").trim().toLowerCase();
        if (clean && clean.endsWith(`.${domain}`) && !seen.has(clean)) {
          seen.add(clean);
          results.push({ name: clean, source: "anubis" });
        }
      }
      return results.slice(0, 80);
    } finally { clearTimeout(timer); }
  } catch (err) {
    logger.warn({ err, domain }, "Anubis lookup failed");
    return [];
  }
}

async function fetchSubdomainsFromRapidDNS(domain: string): Promise<Subdomain[]> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const res = await fetch(`https://rapiddns.io/subdomain/${domain}?full=1&down=1#result`, {
        signal: controller.signal,
        headers: { "User-Agent": "Mozilla/5.0" }
      });
      if (!res.ok) return [];
      const html = await res.text();
      const matches = html.matchAll(/<td>([a-z0-9._-]+\.[a-z]{2,})<\/td>/gi);
      const seen = new Set<string>();
      const results: Subdomain[] = [];
      for (const m of matches) {
        const clean = m[1].trim().toLowerCase();
        if (clean && clean.endsWith(`.${domain}`) && !seen.has(clean)) {
          seen.add(clean);
          results.push({ name: clean, source: "rapiddns" });
        }
      }
      return results.slice(0, 80);
    } finally { clearTimeout(timer); }
  } catch (err) {
    logger.warn({ err, domain }, "RapidDNS lookup failed");
    return [];
  }
}

async function fetchSubdomainsFromUrlScan(domain: string): Promise<Subdomain[]> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const res = await fetch(
        `https://urlscan.io/api/v1/search/?q=domain:${domain}&size=200`,
        { signal: controller.signal, headers: { "User-Agent": "osint-tool/1.0" } }
      );
      if (!res.ok) return [];
      const data = await res.json() as { results?: Array<{ page?: { domain?: string } }> };
      if (!data.results) return [];
      const seen = new Set<string>();
      const results: Subdomain[] = [];
      for (const item of data.results) {
        const name = (item.page?.domain ?? "").trim().toLowerCase();
        if (name && name.endsWith(`.${domain}`) && !seen.has(name)) {
          seen.add(name);
          results.push({ name, source: "urlscan" });
        }
      }
      return results.slice(0, 80);
    } finally { clearTimeout(timer); }
  } catch (err) {
    logger.warn({ err, domain }, "urlscan subdomain lookup failed");
    return [];
  }
}

const COMMON_SUBDOMAINS = [
  "www","mail","webmail","ns1","ns2","ns3","dns","dns1","dns2",
  "vpn","remote","rdp","api","app","apps","dev","staging","test","beta","demo","admin","panel",
  "cpanel","whm","portal","dashboard","login","secure","auth","sso","intranet","internal",
  "blog","shop","store","pay","payment","owa","exchange","m","mobile","static","cdn","media",
  "img","images","assets","upload","download","files","backup","git","gitlab","github","jira",
  "confluence","wiki","docs","help","support","ticket","crm","erp","cloud","hosting","server",
  "host","mx","mail2","email","newsletter","list","news","forum","chat","video","meet",
  "conference","monitor","nagios","grafana","kibana","elastic","jenkins","ci","deploy","status",
  "health","ping","api2","v1","v2","old","new","staging2","uat","qa","prod","production",
  // Turkish municipality / government specific
  "e","etahsilat","tahsilat","edevlet","eodeme","odeme","basvuru","hizmet","keos","webtapu",
  "ilan","ihale","evrak","belge","bilgi","duyuru","meclis","muhtarlik","nufus","izin",
  "ruhsat","imar","kentrehberi","bimer","cbs","gis","harita","kent","smart","akilli",
  "earsiv","arsiv","belgesorgu","vezneler","online","destek","halk","talep","sozlesme",
  "intranet2","ekampus","ogrenci","personel","sgk","vergi","gelir","beyan",
];

async function fetchSubdomainsFromHttpCrawl(domain: string): Promise<Subdomain[]> {
  const seen = new Set<string>();
  const results: Subdomain[] = [];
  const subdomainPattern = new RegExp(`https?://([a-z0-9._-]+\\.${domain.replace(/\./g, "\\.")})`, "gi");

  const extractFromText = (text: string) => {
    for (const m of text.matchAll(subdomainPattern)) {
      const name = m[1].toLowerCase();
      if (!seen.has(name) && name !== domain) {
        seen.add(name);
        results.push({ name, source: "httpcrawl" });
      }
    }
  };

  const urls = [
    `https://${domain}`,
    `http://${domain}`,
    `https://${domain}/robots.txt`,
    `https://${domain}/sitemap.xml`,
    `https://${domain}/sitemap_index.xml`,
  ];

  const fetchPage = async (url: string): Promise<string> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { "User-Agent": "Mozilla/5.0 (compatible; osint-crawler/1.0)" },
        redirect: "follow",
      });
      if (!res.ok) return "";
      return await res.text();
    } catch { return ""; }
    finally { clearTimeout(timer); }
  };

  try {
    const pages = await Promise.allSettled(urls.map(fetchPage));
    for (const p of pages) {
      if (p.status === "fulfilled" && p.value) extractFromText(p.value);
    }

    // Follow first few internal links to find more subdomains
    const firstPage = pages[0];
    if (firstPage.status === "fulfilled" && firstPage.value) {
      const links = [...firstPage.value.matchAll(/href=["']([^"']+)["']/gi)]
        .map(m => m[1])
        .filter(href => href.startsWith("https://") || href.startsWith("http://"))
        .filter(href => href.includes(domain))
        .slice(0, 10);
      const linked = await Promise.allSettled(links.map(fetchPage));
      for (const p of linked) {
        if (p.status === "fulfilled" && p.value) extractFromText(p.value);
      }
    }
  } catch (err) {
    logger.warn({ err, domain }, "HTTP crawl subdomain discovery failed");
  }

  return results;
}

async function bruteforceSubdomains(domain: string): Promise<Subdomain[]> {
  // Wildcard DNS tespiti: rastgele bir subdomain resolve ederse wildcard var demektir,
  // brute-force'u atla (tüm wordlist sahte pozitif döner).
  const garbageLabel = `xn--thisdoesnotexist-${Math.random().toString(36).slice(2, 10)}`;
  const wildcardIps = new Set<string>();
  try {
    const wcIps = await dns.resolve4(`${garbageLabel}.${domain}`);
    wcIps.forEach(ip => wildcardIps.add(ip));
    logger.warn({ domain, wildcardIps: [...wildcardIps] }, "Wildcard DNS detected – skipping brute-force to avoid false positives");
    return [];
  } catch {
    // Wildcard yok, devam
  }

  const results: Subdomain[] = [];
  const concurrency = 20;
  const names = COMMON_SUBDOMAINS.map(s => `${s}.${domain}`);

  for (let i = 0; i < names.length; i += concurrency) {
    const batch = names.slice(i, i + concurrency);
    const resolved = await Promise.allSettled(
      batch.map(async (fqdn) => {
        try {
          const ips = await dns.resolve4(fqdn);
          // Tüm IP'ler wildcard IP'siyle aynıysa (edge case) atla
          if (ips.length > 0 && ips.every(ip => wildcardIps.has(ip))) return null;
          return fqdn;
        } catch {
          try {
            await dns.resolve6(fqdn);
            return fqdn;
          } catch {
            return null;
          }
        }
      })
    );
    for (const r of resolved) {
      if (r.status === "fulfilled" && r.value) {
        results.push({ name: r.value, source: "bruteforce" });
      }
    }
  }

  // İkinci seviye: bulunan her subdomain için www.{sub} kontrol et (ör: www.ebelediye.darende.bel.tr)
  const secondLevel = await Promise.allSettled(
    results.map(async (sub) => {
      const wwwFqdn = `www.${sub.name}`;
      try {
        const ips = await dns.resolve4(wwwFqdn);
        if (ips.length > 0 && ips.every(ip => wildcardIps.has(ip))) return null;
        return wwwFqdn;
      } catch {
        return null;
      }
    })
  );
  for (const r of secondLevel) {
    if (r.status === "fulfilled" && r.value) {
      results.push({ name: r.value, source: "bruteforce" });
    }
  }

  return results;
}

async function fetchSubdomains(domain: string): Promise<Subdomain[]> {
  const [crtSh, hackerTarget, otx, anubis, rapidDns, urlScan, bruteforce, httpCrawl] = await Promise.allSettled([
    fetchSubdomainsFromCrtSh(domain),
    fetchSubdomainsFromHackerTarget(domain),
    fetchSubdomainsFromOTX(domain),
    fetchSubdomainsFromAnubis(domain),
    fetchSubdomainsFromRapidDNS(domain),
    fetchSubdomainsFromUrlScan(domain),
    bruteforceSubdomains(domain),
    fetchSubdomainsFromHttpCrawl(domain),
  ]);

  const seen = new Set<string>();
  const merged: Subdomain[] = [];

  const addAll = (items: Subdomain[]) => {
    for (const sub of items) {
      if (!seen.has(sub.name)) { seen.add(sub.name); merged.push(sub); }
    }
  };

  if (crtSh.status === "fulfilled")       addAll(crtSh.value);
  if (hackerTarget.status === "fulfilled") addAll(hackerTarget.value);
  if (otx.status === "fulfilled")          addAll(otx.value);
  if (anubis.status === "fulfilled")       addAll(anubis.value);
  if (rapidDns.status === "fulfilled")     addAll(rapidDns.value);
  if (urlScan.status === "fulfilled")      addAll(urlScan.value);
  if (bruteforce.status === "fulfilled")   addAll(bruteforce.value);
  if (httpCrawl.status === "fulfilled")    addAll(httpCrawl.value);

  logger.info({
    domain, total: merged.length,
    crtSh: crtSh.status, hackerTarget: hackerTarget.status, otx: otx.status,
    anubis: anubis.status, rapidDns: rapidDns.status, urlScan: urlScan.status,
    bruteforce: bruteforce.status === "fulfilled" ? bruteforce.value.length : "rejected",
    httpCrawl: httpCrawl.status === "fulfilled" ? httpCrawl.value.length : "rejected",
  }, "Subdomain discovery complete");
  return merged.slice(0, 200);
}

async function resolveDnsRecords(domain: string): Promise<DnsRecord[]> {
  const records: DnsRecord[] = [];

  try { const r = await dns.resolve4(domain);  r.forEach(v => records.push({ type: "A",     value: v })); } catch {}
  try { const r = await dns.resolve6(domain);  r.forEach(v => records.push({ type: "AAAA",  value: v })); } catch {}
  try { const r = await dns.resolveMx(domain); r.forEach(v => records.push({ type: "MX",    value: `${v.priority} ${v.exchange}` })); } catch {}
  try { const r = await dns.resolveNs(domain); r.forEach(v => records.push({ type: "NS",    value: v })); } catch {}
  try { const r = await dns.resolveTxt(domain);r.forEach(v => records.push({ type: "TXT",   value: v.join("") })); } catch {}
  try { const r = await dns.resolveTxt(`_dmarc.${domain}`); r.forEach(v => records.push({ type: "DMARC", value: v.join("") })); } catch {}
  try { const r = await dns.resolveCaa(domain); r.forEach(v => records.push({ type: "CAA",  value: `${v.critical} ${v.issue || v.issuewild || ""}` })); } catch {}
  try { const r = await dns.resolveCname(domain); r.forEach(v => records.push({ type: "CNAME", value: v })); } catch {}

  return records;
}

// ─── HTTP Security Headers ────────────────────────────────────────────────────

async function getHttpSecurityHeaders(domain: string): Promise<HttpSecurityHeader[]> {
  const HEADER_DEFS: { name: string; key: string; description: string; severity: HttpSecurityHeader["severity"] }[] = [
    { name: "Content-Security-Policy",  key: "content-security-policy",  description: "Prevents XSS and data injection attacks by whitelisting content sources.", severity: "high"   },
    { name: "Strict-Transport-Security",key: "strict-transport-security", description: "Forces HTTPS connections (HSTS) — prevents protocol downgrade attacks.",      severity: "high"   },
    { name: "X-Frame-Options",          key: "x-frame-options",           description: "Prevents clickjacking by controlling iframe embedding of the page.",          severity: "medium" },
    { name: "X-Content-Type-Options",   key: "x-content-type-options",    description: "Prevents MIME-type sniffing attacks.",                                        severity: "medium" },
    { name: "Referrer-Policy",          key: "referrer-policy",           description: "Controls how much referrer information is sent with requests.",                severity: "low"    },
    { name: "Permissions-Policy",       key: "permissions-policy",        description: "Controls which browser features and APIs can be used.",                       severity: "low"    },
  ];

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    let res: Response | undefined;
    try {
      res = await fetch(`https://${domain}`, { method: "HEAD", signal: controller.signal, redirect: "follow" });
    } catch {
      try { res = await fetch(`http://${domain}`, { method: "HEAD", signal: controller.signal, redirect: "follow" }); } catch {}
    }
    clearTimeout(timer);
    if (!res) return [];
    return HEADER_DEFS.map(h => ({
      name: h.name, present: res!.headers.has(h.key),
      value: res!.headers.get(h.key) ?? undefined,
      description: h.description, severity: h.severity,
    }));
  } catch {
    return [];
  }
}

// ─── HTTP-based technology fingerprinting ────────────────────────────────────

async function detectTechnologiesFromHttp(domain: string): Promise<TechInfo[]> {
  const techs: TechInfo[] = [];
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let res: Response | undefined;
    try {
      res = await fetch(`https://${domain}`, { signal: controller.signal, redirect: "follow" });
    } catch {
      try { res = await fetch(`http://${domain}`, { signal: controller.signal, redirect: "follow" }); } catch {}
    }
    clearTimeout(timer);
    if (!res) return techs;

    const server    = res.headers.get("server")       ?? "";
    const poweredBy = res.headers.get("x-powered-by") ?? "";
    const cookie    = res.headers.get("set-cookie")   ?? "";
    const body      = await res.text().catch(() => "");

    // Web server
    const nginxM = server.match(/nginx\/?(\S+)?/i);
    if (nginxM) techs.push({ category: "Web Server", name: "Nginx", version: nginxM[1] || undefined, confidence: 99 });
    const apacheM = server.match(/apache\/?(\S+)?/i);
    if (apacheM) techs.push({ category: "Web Server", name: "Apache", version: apacheM[1] || undefined, confidence: 99 });
    const iisM = server.match(/microsoft-iis\/?(\S+)?/i);
    if (iisM) techs.push({ category: "Web Server", name: "IIS", version: iisM[1] || undefined, confidence: 99 });
    if (/litespeed/i.test(server)) techs.push({ category: "Web Server", name: "LiteSpeed", confidence: 99 });
    if (/openresty/i.test(server)) techs.push({ category: "Web Server", name: "OpenResty", confidence: 99 });
    if (/cloudflare/i.test(server)) techs.push({ category: "Web Server", name: "Cloudflare", confidence: 99 });
    if (/gunicorn/i.test(server)) techs.push({ category: "Web Server", name: "Gunicorn", confidence: 99 });

    // Backend language
    const phpM = poweredBy.match(/php\/?(\S+)?/i);
    if (phpM) techs.push({ category: "Backend Language", name: "PHP", version: phpM[1] || undefined, confidence: 99 });
    if (/asp\.net/i.test(poweredBy)) {
      const v = res.headers.get("x-aspnet-version") ?? "";
      techs.push({ category: "Backend Framework", name: "ASP.NET", version: v || undefined, confidence: 99 });
    }
    if (/express/i.test(poweredBy)) techs.push({ category: "Backend Framework", name: "Express", confidence: 90 });

    // CMS
    if (body.includes("wp-content/") || body.includes("wp-includes/")) {
      const wpV = body.match(/<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([\d.]+)["']/i)?.[1]
               ?? body.match(/content=["']WordPress\s+([\d.]+)["']/i)?.[1];
      techs.push({ category: "CMS", name: "WordPress", version: wpV, confidence: 95 });
    }
    if (body.includes("/components/com_") || body.includes("Joomla")) techs.push({ category: "CMS", name: "Joomla", confidence: 90 });
    if (body.includes("sites/default/files") || body.includes("Drupal.settings")) techs.push({ category: "CMS", name: "Drupal", confidence: 90 });

    // JS Frameworks
    if (body.includes("__NEXT_DATA__") || body.includes("/_next/")) techs.push({ category: "Frontend Framework", name: "Next.js", confidence: 95 });
    if (body.includes("__nuxt") || body.includes("__NUXT_")) techs.push({ category: "Frontend Framework", name: "Nuxt.js", confidence: 90 });
    if (body.includes("data-reactroot") || body.includes("__REACT_")) techs.push({ category: "Frontend Framework", name: "React", confidence: 80 });
    if (/ng-version|angular/i.test(body)) techs.push({ category: "Frontend Framework", name: "Angular", confidence: 75 });
    if (body.includes("data-v-") || body.includes("__vue__")) techs.push({ category: "Frontend Framework", name: "Vue.js", confidence: 80 });

    // Libraries & tools
    const jqM = body.match(/jquery[.\-\/](\d+\.\d+[.\d]*)/i);
    if (jqM || body.includes("jquery.min.js")) techs.push({ category: "JavaScript Library", name: "jQuery", version: jqM?.[1], confidence: 90 });
    if (body.includes("bootstrap")) techs.push({ category: "CSS Framework", name: "Bootstrap", confidence: 80 });
    if (body.includes("tailwind")) techs.push({ category: "CSS Framework", name: "Tailwind CSS", confidence: 80 });
    if (body.includes("google-analytics.com") || body.includes("gtag(")) techs.push({ category: "Analytics", name: "Google Analytics", confidence: 90 });
    if (body.includes("woocommerce")) techs.push({ category: "E-Commerce", name: "WooCommerce", confidence: 95 });
    if (body.includes("csrfmiddlewaretoken")) techs.push({ category: "Backend Framework", name: "Django", confidence: 80 });
    if (cookie.includes("laravel_session") || body.includes("Laravel")) techs.push({ category: "Backend Framework", name: "Laravel", confidence: 85 });

    // More CMS/platforms
    if (body.includes("Magento") || body.includes("/mage/requirejs") || body.includes("mage/mage.js") || (cookie.includes("PHPSESSID") && body.includes("catalog/product"))) techs.push({ category: "E-Commerce", name: "Magento", confidence: 85 });
    if (body.includes("Shopify") || body.includes("cdn.shopify.com")) techs.push({ category: "E-Commerce", name: "Shopify", confidence: 95 });
    if (body.includes("PrestaShop") || body.includes("prestashop")) techs.push({ category: "E-Commerce", name: "PrestaShop", confidence: 90 });
    if (body.includes("/typo3/") || body.includes("typo3temp")) techs.push({ category: "CMS", name: "TYPO3", confidence: 90 });
    if (body.includes("ghost-url") || body.includes("ghost/api")) techs.push({ category: "CMS", name: "Ghost", confidence: 90 });
    if (body.includes("/craft/") || body.includes("craftcms")) techs.push({ category: "CMS", name: "Craft CMS", confidence: 85 });
    if (body.includes("squarespace") || body.includes("static.squarespace.com")) techs.push({ category: "CMS", name: "Squarespace", confidence: 95 });
    if (body.includes("cdn.wix.com") || body.includes("wixstatic.com")) techs.push({ category: "CMS", name: "Wix", confidence: 95 });
    if (body.includes("webflow.io") || body.includes("assets.website-files.com")) techs.push({ category: "CMS", name: "Webflow", confidence: 95 });

    // More JS frameworks
    if (/gatsby-image|gatsby-plugin|___gatsby/i.test(body)) techs.push({ category: "Frontend Framework", name: "Gatsby", confidence: 90 });
    if (body.includes("svelte") || body.includes("__svelte")) techs.push({ category: "Frontend Framework", name: "Svelte", confidence: 80 });
    if (body.includes("ember.js") || body.includes("Ember.")) techs.push({ category: "Frontend Framework", name: "Ember.js", confidence: 85 });

    // Analytics & marketing
    if (body.includes("google-analytics.com/ga.js") || /ga\(['"]send['"]/i.test(body)) techs.push({ category: "Analytics", name: "Google Analytics (UA)", confidence: 90 });
    if (body.includes("googletagmanager.com")) techs.push({ category: "Tag Manager", name: "Google Tag Manager", confidence: 95 });
    if (body.includes("hotjar.com") || body.includes("_hjSettings")) techs.push({ category: "Analytics", name: "Hotjar", confidence: 95 });
    if (body.includes("clarity.ms") || body.includes("microsoft.clarity")) techs.push({ category: "Analytics", name: "Microsoft Clarity", confidence: 95 });
    if (body.includes("facebook.net/en_US/fbevents.js") || body.includes("fbq(")) techs.push({ category: "Marketing", name: "Facebook Pixel", confidence: 90 });
    if (body.includes("connect.facebook.net")) techs.push({ category: "Social", name: "Facebook SDK", confidence: 85 });

    // CDN/Asset delivery
    if (body.includes("cdn.jsdelivr.net")) techs.push({ category: "CDN", name: "jsDelivr", confidence: 85 });
    if (body.includes("cdnjs.cloudflare.com")) techs.push({ category: "CDN", name: "Cloudflare CDN", confidence: 85 });
    if (body.includes("fonts.googleapis.com")) techs.push({ category: "Fonts", name: "Google Fonts", confidence: 99 });
    if (body.includes("use.fontawesome.com") || body.includes("font-awesome")) techs.push({ category: "Icons", name: "Font Awesome", confidence: 90 });

    // Turkish-specific & gov
    if (body.includes("turkiye.gov.tr") || body.includes("e-devlet")) techs.push({ category: "Integration", name: "e-Devlet (Turkish Gov)", confidence: 90 });
    if (/simge\.gov\.tr|belediye\.gov\.tr/i.test(body)) techs.push({ category: "Platform", name: "Municipal Gov Portal", confidence: 85 });

    // Cookie-based detection
    if (cookie.includes("ASPSESSIONID") || cookie.includes("ASP.NET")) techs.push({ category: "Backend Framework", name: "ASP.NET", confidence: 80 });
    if (cookie.includes("JSESSIONID")) techs.push({ category: "Backend Language", name: "Java", confidence: 80 });
    if (cookie.includes("rack.session") || cookie.includes("_session_id")) techs.push({ category: "Backend Framework", name: "Ruby on Rails", confidence: 75 });

    // Security / WAF
    if (res.headers.has("x-sucuri-id") || res.headers.has("x-sucuri-cache")) techs.push({ category: "WAF", name: "Sucuri WAF", confidence: 99 });
    if (res.headers.has("cf-ray")) techs.push({ category: "CDN/WAF", name: "Cloudflare", confidence: 99 });
    if (res.headers.has("x-cache") && /varnish/i.test(res.headers.get("x-cache") ?? "")) techs.push({ category: "Cache", name: "Varnish", confidence: 95 });
  } catch { /* silent */ }
  return techs;
}

// ─── Cloud infrastructure detection from DNS ─────────────────────────────────

function detectCloudInfrastructure(dnsRecords: DnsRecord[]): CloudService[] {
  const services: CloudService[] = [];
  const seen = new Set<string>();
  const add = (provider: string, service: string, evidence: string) => {
    const k = `${provider}:${service}`;
    if (!seen.has(k)) { seen.add(k); services.push({ provider, service, evidence }); }
  };

  const CNAME_MAP: [RegExp, string, string][] = [
    [/cloudflare/i,           "Cloudflare",       "CDN / DDoS Protection"],
    [/cloudfront\.net/i,      "AWS",              "CloudFront CDN"],
    [/elb\.amazonaws\.com/i,  "AWS",              "Elastic Load Balancer"],
    [/amazonaws\.com/i,       "AWS",              "Cloud Infrastructure"],
    [/azurewebsites\.net/i,   "Microsoft Azure",  "App Service"],
    [/cloudapp\.azure\.com/i, "Microsoft Azure",  "Cloud App"],
    [/azure\.com/i,           "Microsoft Azure",  "Azure Service"],
    [/appspot\.com/i,         "Google Cloud",     "App Engine"],
    [/googleusercontent\.com/i,"Google Cloud",    "Cloud Storage/Run"],
    [/googleapis\.com/i,      "Google Cloud",     "API/Service"],
    [/fastly\.net/i,          "Fastly",           "CDN"],
    [/akamaiedge\.net/i,      "Akamai",           "CDN"],
    [/akamaized\.net/i,       "Akamai",           "Media CDN"],
    [/vercel\.app/i,          "Vercel",           "Edge Hosting"],
    [/netlify\.app/i,         "Netlify",          "Serverless Hosting"],
    [/heroku/i,               "Heroku",           "Cloud Platform"],
    [/github\.io/i,           "GitHub",           "GitHub Pages"],
    [/digitalocean/i,         "DigitalOcean",     "Cloud VPS"],
    [/wpengine/i,             "WP Engine",        "Managed WordPress"],
    [/sucuri\.net/i,          "Sucuri",           "WAF / CDN"],
  ];

  for (const r of dnsRecords) {
    if (r.type === "CNAME" || r.type === "NS" || r.type === "MX") {
      for (const [pat, provider, service] of CNAME_MAP) {
        if (pat.test(r.value)) add(provider, service, `${r.type}: ${r.value}`);
      }
    }
    if (r.type === "A") {
      // Cloudflare IP ranges: 104.16-31.x.x, 172.64-67.x.x, 198.41.x.x
      if (/^104\.1[6-9]\.|^104\.2[0-9]\.|^104\.3[01]\./.test(r.value) ||
          /^172\.6[4-7]\./.test(r.value) || /^198\.41\./.test(r.value))
        add("Cloudflare", "CDN / DDoS Protection", `A: ${r.value}`);
    }
  }
  return services;
}

// ─── HIBP breach check ────────────────────────────────────────────────────────

async function checkEmailBreaches(emails: string[]): Promise<EmailBreach[]> {
  const key = process.env.HIBP_API_KEY;
  if (!key) return emails.map(e => ({ email: e, breachCount: 0, checked: false }));

  const results: EmailBreach[] = [];
  for (const email of emails.slice(0, 6)) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 6000);
      const res = await fetch(
        `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}`,
        { headers: { "hibp-api-key": key, "user-agent": "OSINTDomainAnalyzer/1.0" }, signal: controller.signal }
      );
      clearTimeout(timer);
      if (res.status === 200) {
        const data = await res.json() as Array<{ Name: string }>;
        results.push({ email, breachCount: data.length, breachNames: data.slice(0, 5).map(b => b.Name), checked: true });
      } else if (res.status === 404) {
        results.push({ email, breachCount: 0, checked: true });
      } else {
        results.push({ email, breachCount: 0, checked: false });
      }
      await new Promise(r => setTimeout(r, 1600)); // HIBP: 1 req/1.5s
    } catch {
      results.push({ email, breachCount: 0, checked: false });
    }
  }
  return results;
}

// ─── Score breakdown builder ──────────────────────────────────────────────────

function buildScoreBreakdown(checks: SecurityCheck[], ssl: SslInfo | undefined, httpHeaders: HttpSecurityHeader[]): ScoreBreakdownItem[] {
  const items: ScoreBreakdownItem[] = [];

  const find = (name: string) => checks.find(c => c.name === name);

  // Email Security — 35%
  const spf   = find("SPF Record");
  const dmarc = find("DMARC Record");
  items.push({ category: "Email Security (35%)", item: "SPF Record",   points: spf?.status   === "pass" ? 18 : 0, maxPoints: 18, status: spf?.status   === "pass" ? "pass" : "fail" });
  items.push({ category: "Email Security (35%)", item: "DMARC Record", points: dmarc?.status === "pass" ? 17 : 0, maxPoints: 17, status: dmarc?.status === "pass" ? "pass" : "fail" });

  // SSL Security — 25%
  const sslPts = ssl ? (ssl.daysRemaining > 60 ? 25 : ssl.daysRemaining > 30 ? 15 : ssl.daysRemaining > 0 ? 8 : 0) : 0;
  const sslSt: ScoreBreakdownItem["status"] = ssl ? (ssl.daysRemaining > 30 ? "pass" : ssl.daysRemaining > 0 ? "partial" : "fail") : "fail";
  items.push({ category: "SSL Security (25%)", item: ssl ? `SSL Valid (${ssl.daysRemaining} days left, ${ssl.issuer})` : "SSL Certificate", points: sslPts, maxPoints: 25, status: sslSt });

  // DNS Security — 20%
  const caa = find("CAA Record");
  items.push({ category: "DNS Security (20%)", item: "CAA Record",    points: caa?.status === "pass" ? 12 : caa?.status === "warning" ? 6 : 0, maxPoints: 12, status: caa?.status === "pass" ? "pass" : caa?.status === "warning" ? "partial" : "fail" });
  items.push({ category: "DNS Security (20%)", item: "DNS Baseline",  points: 8, maxPoints: 8, status: "pass" });

  // Network Security — 20%
  const portCheck = checks.find(c => c.name.includes("Port") || c.name.includes("Exposed"));
  const vulnCheck = checks.find(c => c.name.includes("CVE") || c.name.includes("Vuln"));
  const netBase   = portCheck?.status === "fail" ? 2 : portCheck?.status === "warning" ? 8 : 16;
  const netFinal  = vulnCheck?.status === "fail" ? Math.floor(netBase * 0.5) : netBase;
  items.push({ category: "Network Security (20%)", item: "Open Port Exposure", points: netFinal, maxPoints: 20, status: portCheck?.status === "fail" ? "fail" : portCheck?.status === "warning" ? "partial" : "pass" });

  // HTTP Headers — 20 points max
  if (httpHeaders.length > 0) {
    const highHeaders   = httpHeaders.filter(h => h.severity === "high");
    const mediumHeaders = httpHeaders.filter(h => h.severity === "medium");
    const highPts   = highHeaders.filter(h => h.present).length * 7;   // 2 × 7 = 14
    const mediumPts = mediumHeaders.filter(h => h.present).length * 3;  // 2 × 3 = 6
    const pts = Math.min(highPts + mediumPts, 20);
    const missingHigh = highHeaders.filter(h => !h.present).length;
    const status: ScoreBreakdownItem["status"] = missingHigh === 0 ? "pass" : missingHigh === 1 ? "partial" : "fail";
    items.push({ category: "HTTP Headers (bonus)", item: `Security Headers (${httpHeaders.filter(h => h.present).length}/${httpHeaders.length} present)`, points: pts, maxPoints: 20, status });
  }

  return items;
}

async function getIpInfo(ip: string): Promise<{
  asn?: string; asnOrg?: string; country?: string;
  city?: string; isp?: string; latitude?: number; longitude?: number;
}> {
  // Primary: ip-api.com — free, no key, 45 req/min
  try {
    const data = await fetchJson(
      `http://ip-api.com/json/${ip}?fields=status,country,city,isp,org,as,lat,lon`
    ) as Record<string, unknown>;
    if (data.status === "success") {
      // "as" field looks like "AS15169 Google LLC" — split out the number
      const asField = typeof data.as === "string" ? data.as : "";
      const asnMatch = asField.match(/^(AS\d+)\s*(.*)/);
      return {
        asn:      asnMatch ? asnMatch[1] : undefined,
        asnOrg:   typeof data.org === "string" && data.org ? data.org
                    : asnMatch?.[2] || undefined,
        country:  typeof data.country === "string" ? data.country : undefined,
        city:     typeof data.city    === "string" ? data.city    : undefined,
        isp:      typeof data.isp     === "string" ? data.isp     : undefined,
        latitude: typeof data.lat     === "number" ? data.lat     : undefined,
        longitude:typeof data.lon     === "number" ? data.lon     : undefined,
      };
    }
  } catch (err) {
    logger.warn({ err, ip }, "ip-api.com lookup failed, trying fallback");
  }

  // Fallback: ipwho.is — free, no key
  try {
    const data = await fetchJson(`https://ipwho.is/${ip}`) as Record<string, unknown>;
    if (data.success === true) {
      const connection = data.connection as Record<string, unknown> | undefined;
      return {
        asn:      connection && typeof connection.asn    === "number" ? `AS${connection.asn}` : undefined,
        asnOrg:   connection && typeof connection.org    === "string" ? connection.org         : undefined,
        country:  typeof data.country  === "string" ? data.country  : undefined,
        city:     typeof data.city     === "string" ? data.city     : undefined,
        isp:      connection && typeof connection.isp    === "string" ? connection.isp          : undefined,
        latitude: typeof data.latitude === "number" ? data.latitude : undefined,
        longitude:typeof data.longitude=== "number" ? data.longitude: undefined,
      };
    }
  } catch (err) {
    logger.warn({ err, ip }, "ipwho.is lookup failed");
  }

  return {};
}

async function getSslInfoFromHost(host: string): Promise<SslInfo | undefined> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port: 443, servername: host, rejectUnauthorized: false, timeout: 10000 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          socket.destroy();
          if (!cert || !cert.valid_from) { resolve(undefined); return; }
          const validTo = new Date(cert.valid_to);
          const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / 86400000);
          const issuer = cert.issuer?.O || cert.issuer?.CN || "Unknown";
          resolve({
            issuer,
            validFrom: new Date(cert.valid_from).toISOString(),
            validTo: validTo.toISOString(),
            daysRemaining,
            grade: daysRemaining > 60 ? "A" : daysRemaining > 0 ? "B" : "F",
          });
        } catch { socket.destroy(); resolve(undefined); }
      }
    );
    socket.on("error", () => resolve(undefined));
    socket.setTimeout(10000, () => { socket.destroy(); resolve(undefined); });
  });
}

async function getSslInfo(domain: string): Promise<SslInfo | undefined> {
  // Try bare domain first, then www. prefix as fallback, with up to 2 attempts each
  const targets = [domain, `www.${domain}`];
  for (const target of targets) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await getSslInfoFromHost(target);
      if (result) return result;
    }
  }
  return undefined;
}

function detectTechnologies(domain: string, records: DnsRecord[], ssl: SslInfo | undefined): TechInfo[] {
  const techs: TechInfo[] = [];

  const mxRecord = records.find(r => r.type === "MX");
  if (mxRecord) {
    if (mxRecord.value.toLowerCase().includes("google"))     techs.push({ category: "Email", name: "Google Workspace", confidence: 95 });
    else if (mxRecord.value.toLowerCase().includes("outlook") || mxRecord.value.toLowerCase().includes("microsoft")) techs.push({ category: "Email", name: "Microsoft 365", confidence: 95 });
    else if (mxRecord.value.toLowerCase().includes("yahoo")) techs.push({ category: "Email", name: "Yahoo Mail", confidence: 90 });
  }

  const nsRecords = records.filter(r => r.type === "NS");
  if (nsRecords.some(r => r.value.toLowerCase().includes("cloudflare"))) techs.push({ category: "CDN/DNS", name: "Cloudflare", confidence: 99 });
  else if (nsRecords.some(r => r.value.toLowerCase().includes("awsdns"))) techs.push({ category: "DNS", name: "Amazon Route 53", confidence: 99 });
  else if (nsRecords.some(r => r.value.toLowerCase().includes("google"))) techs.push({ category: "DNS", name: "Google Cloud DNS", confidence: 99 });

  if (records.some(r => r.type === "TXT" && r.value.toLowerCase().startsWith("v=spf1"))) techs.push({ category: "Email Security", name: "SPF", confidence: 100 });
  if (records.some(r => r.type === "DMARC")) techs.push({ category: "Email Security", name: "DMARC", confidence: 100 });
  if (records.some(r => r.type === "CAA"))   techs.push({ category: "SSL Security",   name: "CAA Records", confidence: 100 });

  if (ssl) {
    const issuerLower = ssl.issuer.toLowerCase();
    if (issuerLower.includes("let's encrypt") || issuerLower.includes("letsencrypt")) techs.push({ category: "SSL Certificate", name: "Let's Encrypt", confidence: 99 });
    else if (issuerLower.includes("comodo") || issuerLower.includes("sectigo")) techs.push({ category: "SSL Certificate", name: "Sectigo/Comodo", confidence: 99 });
    else if (issuerLower.includes("digicert"))   techs.push({ category: "SSL Certificate", name: "DigiCert", confidence: 99 });
    else if (issuerLower.includes("cloudflare")) techs.push({ category: "SSL Certificate", name: "Cloudflare SSL", confidence: 99 });
    else techs.push({ category: "SSL Certificate", name: ssl.issuer, confidence: 90 });
  }

  if (domain.endsWith(".gov.tr") || domain.endsWith(".bel.tr")) techs.push({ category: "Infrastructure", name: "Government/Municipal Hosting", confidence: 80 });

  return techs;
}

function buildBaseSecurityChecks(records: DnsRecord[], ssl: SslInfo | undefined): SecurityCheck[] {
  const checks: SecurityCheck[] = [];

  const hasSPF   = records.some(r => r.type === "TXT"   && r.value.toLowerCase().startsWith("v=spf1"));
  const hasDMARC = records.some(r => r.type === "DMARC");
  const hasCAA   = records.some(r => r.type === "CAA");
  const hasMX    = records.some(r => r.type === "MX");

  checks.push({ name: "SPF Record",   status: hasSPF   ? "pass" : "fail",    description: hasSPF   ? "SPF record found — email spoofing protection enabled."            : "No SPF record detected. Domain is vulnerable to email spoofing.",      riskLevel: hasSPF   ? "low" : "high"   });
  checks.push({ name: "DMARC Record", status: hasDMARC ? "pass" : "fail",    description: hasDMARC ? "DMARC policy found — phishing attack surface reduced."            : "No DMARC record found. Domain is at high risk of phishing attacks.",   riskLevel: hasDMARC ? "low" : "high"   });
  checks.push({ name: "CAA Record",   status: hasCAA   ? "pass" : "warning", description: hasCAA   ? "CAA record present — restricts unauthorized SSL issuance."        : "No CAA record. Any CA can issue certificates for this domain.",         riskLevel: hasCAA   ? "low" : "medium" });
  checks.push({ name: "MX Records",   status: hasMX    ? "pass" : "warning", description: hasMX    ? "Mail server records found."                                        : "No MX records — domain may not accept email.",                          riskLevel: "low" });

  if (ssl) {
    const st = ssl.daysRemaining > 30 ? "pass" : ssl.daysRemaining > 0 ? "warning" : "fail";
    checks.push({ name: "SSL Certificate Validity", status: st, description: ssl.daysRemaining > 0 ? `SSL certificate valid for ${ssl.daysRemaining} more days. Issuer: ${ssl.issuer}.` : "SSL certificate has expired!", riskLevel: st === "pass" ? "low" : st === "warning" ? "medium" : "critical" });
  } else {
    checks.push({ name: "SSL Certificate", status: "unknown", description: "Could not retrieve SSL certificate information.", riskLevel: "medium" });
  }

  checks.push({ name: "DNSSEC", status: "unknown", description: "DNSSEC validation status could not be confirmed via passive DNS analysis.", riskLevel: "low" });

  return checks;
}

function computeRiskScore(checks: SecurityCheck[], ssl: SslInfo | undefined): RiskScore {
  const dmarcCheck = checks.find(c => c.name === "DMARC Record");
  const spfCheck   = checks.find(c => c.name === "SPF Record");
  const caaCheck   = checks.find(c => c.name === "CAA Record");
  const portCheck  = checks.find(c => c.name.includes("Port") || c.name.includes("Exposed"));
  const vulnCheck  = checks.find(c => c.name.includes("CVE"));

  const emailSecurity  = (dmarcCheck?.status === "pass" ? 50 : 0) + (spfCheck?.status === "pass" ? 50 : 0);
  const dnsSecurity    = (caaCheck?.status === "pass" ? 60 : caaCheck?.status === "warning" ? 30 : 0) + 40;
  const sslSecurity    = ssl ? (ssl.daysRemaining > 60 ? 100 : ssl.daysRemaining > 30 ? 60 : ssl.daysRemaining > 0 ? 30 : 0) : 20;
  const networkBase    = portCheck?.status === "fail" ? 10 : portCheck?.status === "warning" ? 40 : 80;
  const networkSecurity = vulnCheck?.status === "fail" ? Math.floor(networkBase * 0.4) : networkBase;

  const overall = Math.round(emailSecurity * 0.35 + dnsSecurity * 0.20 + sslSecurity * 0.25 + networkSecurity * 0.20);
  const level: RiskScore["level"] = overall >= 75 ? "low" : overall >= 50 ? "medium" : overall >= 25 ? "high" : "critical";

  return { overall, level, breakdown: { emailSecurity, networkSecurity, sslSecurity, dnsSecurity } };
}

function generateEmailPatterns(domain: string): string[] {
  return [`info@${domain}`, `admin@${domain}`, `webmaster@${domain}`, `contact@${domain}`, `support@${domain}`, `noreply@${domain}`, `iletisim@${domain}`, `baskan@${domain}`];
}

function buildGraph(domain: string, ipAddress: string | undefined, subdomains: Subdomain[], records: DnsRecord[]): { nodes: GraphNode[]; edges: GraphEdge[] } {
  const nodes: GraphNode[] = [{ id: domain, label: domain, type: "domain", ip: ipAddress }];
  const edges: GraphEdge[] = [];

  if (ipAddress) {
    nodes.push({ id: ipAddress, label: ipAddress, type: "ip" });
    edges.push({ source: domain, target: ipAddress, label: "A" });
  }

  for (const sub of subdomains.slice(0, 20)) {
    nodes.push({ id: sub.name, label: sub.name, type: "subdomain", ip: sub.ip });
    edges.push({ source: domain, target: sub.name, label: "subdomain" });
    if (sub.ip) {
      const ipId = `ip_${sub.ip}`;
      if (!nodes.find(n => n.id === ipId)) nodes.push({ id: ipId, label: sub.ip, type: "ip" });
      edges.push({ source: sub.name, target: ipId, label: "A" });
    }
  }

  for (const mx of records.filter(r => r.type === "MX")) {
    const parts = mx.value.split(" ");
    const mxHost = parts[1] || parts[0];
    if (mxHost) { nodes.push({ id: `mx_${mxHost}`, label: mxHost, type: "mx" }); edges.push({ source: domain, target: `mx_${mxHost}`, label: "MX" }); }
  }

  for (const ns of records.filter(r => r.type === "NS")) {
    nodes.push({ id: `ns_${ns.value}`, label: ns.value, type: "ns" });
    edges.push({ source: domain, target: `ns_${ns.value}`, label: "NS" });
  }

  return { nodes, edges };
}

// ─── Screenshot via microlink.io (free, no API key) ──────────────────────────

async function fetchScreenshotUrl(domain: string): Promise<string | undefined> {
  try {
    const res = await fetch(
      `https://api.microlink.io/?url=https://${domain}&screenshot=true&meta=false`,
      { signal: AbortSignal.timeout(12_000) }
    );
    if (!res.ok) return undefined;
    const json = await res.json() as { status: string; data?: { screenshot?: { url?: string } } };
    return json.status === "success" ? (json.data?.screenshot?.url ?? undefined) : undefined;
  } catch {
    return undefined;
  }
}

// ─── DNS Blacklist check ──────────────────────────────────────────────────────

const DNSBLS: { zone: string; name: string; description: string }[] = [
  { zone: "zen.spamhaus.org",      name: "Spamhaus ZEN",    description: "Combined spam/exploit block list (Spamhaus)" },
  { zone: "bl.spamcop.net",        name: "SpamCop",         description: "Community spam reporting network" },
  { zone: "dnsbl.sorbs.net",       name: "SORBS",           description: "Spam and Open Relay Blocking System" },
  { zone: "b.barracudacentral.org",name: "Barracuda",       description: "Barracuda reputation block list" },
  { zone: "dnsbl-1.uceprotect.net",name: "UCEPROTECT L1",  description: "Individual spam source block list" },
];

async function checkBlacklists(ip: string): Promise<BlacklistResult[]> {
  if (!ip) return [];
  const parts = ip.split(".").reverse().join(".");
  const results = await Promise.allSettled(
    DNSBLS.map(async ({ zone, name, description }) => {
      try {
        await dns.resolve4(`${parts}.${zone}`);
        return { name, listed: true, description };
      } catch {
        return { name, listed: false, description };
      }
    })
  );
  return results.map((r, i) =>
    r.status === "fulfilled" ? r.value : { name: DNSBLS[i].name, listed: false, description: DNSBLS[i].description }
  );
}

// ─── Phone number extraction ──────────────────────────────────────────────────

async function fetchPageBody(url: string, timeoutMs = 8000): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": "Mozilla/5.0 (compatible; OSINTBot/1.0)" },
    });
    return await res.text().catch(() => "");
  } catch {
    return "";
  } finally {
    clearTimeout(timer);
  }
}

function parsePhoneNumbersFromHtml(html: string): string[] {
  const found = new Set<string>();

  // 1) Extract tel: href links — most reliable
  const telHrefs = html.matchAll(/href="tel:([^"]+)"/gi);
  for (const m of telHrefs) {
    const raw = m[1].replace(/[^\d+]/g, "");
    if (raw.length >= 10) {
      // Normalize to readable format
      if (raw.startsWith("+90") && raw.length === 13) {
        found.add(`+90 ${raw.slice(3, 6)} ${raw.slice(6, 9)} ${raw.slice(9, 11)} ${raw.slice(11)}`);
      } else if (raw.startsWith("90") && raw.length === 12) {
        found.add(`+90 ${raw.slice(2, 5)} ${raw.slice(5, 8)} ${raw.slice(8, 10)} ${raw.slice(10)}`);
      } else if (raw.startsWith("0") && raw.length === 11) {
        found.add(`0${raw.slice(1, 4)} ${raw.slice(4, 7)} ${raw.slice(7, 9)} ${raw.slice(9)}`);
      } else {
        found.add(raw);
      }
    }
  }

  // 2) Fallback: regex on stripped text
  const text = html.replace(/<[^>]+>/g, " ");
  const patterns = [
    /\+90[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}/g,
    /0\s?\(?\d{3}\)?[\s\-]\d{3}[\s\-]\d{2}[\s\-]\d{2}/g,
    /\(0\d{3}\)[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}/g,
    /0\d{3}[\s\-]\d{3}[\s\-]\d{2}[\s\-]\d{2}/g,
  ];
  for (const pat of patterns) {
    const matches = text.match(pat) ?? [];
    for (const m of matches) {
      const cleaned = m.trim().replace(/\s+/g, " ");
      if (cleaned.length >= 10) found.add(cleaned);
    }
  }

  // Deduplicate by digits-only key to avoid "0212 410 06 00" and "0(212) 410 06 00" both appearing
  const seen = new Map<string, string>();
  for (const num of found) {
    const key = num.replace(/\D/g, "");
    if (!seen.has(key)) seen.set(key, num);
  }
  return [...seen.values()].slice(0, 10);
}

async function extractPhoneNumbers(domain: string): Promise<string[]> {
  try {
    // Try homepage (HTTPS first, then HTTP)
    let homeBody = await fetchPageBody(`https://${domain}`);
    if (!homeBody) homeBody = await fetchPageBody(`http://${domain}`);

    const fromHome = parsePhoneNumbersFromHtml(homeBody);
    if (fromHome.length >= 3) return fromHome;

    // Also try contact/iletisim page for more numbers
    const contactPaths = ["/iletisim", "/contact", "/iletisim.html", "/bize-ulasin"];
    for (const path of contactPaths) {
      let contactBody = await fetchPageBody(`https://${domain}${path}`, 6000);
      if (!contactBody) contactBody = await fetchPageBody(`http://${domain}${path}`, 6000);
      if (contactBody) {
        const fromContact = parsePhoneNumbersFromHtml(contactBody);
        // Merge with home results
        const merged = new Set([...fromHome, ...fromContact]);
        if (merged.size > 0) return [...merged].slice(0, 10);
      }
    }

    return fromHome;
  } catch {
    return [];
  }
}

// ─── Main entry point ─────────────────────────────────────────────────────────

export async function analyzeDomain(domain: string): Promise<DomainReport> {
  const analyzedAt = new Date().toISOString();

  // Kick off all independent operations in parallel (screenshot included)
  const [dnsRecords, subdomains, ssl, httpSecurityHeaders, httpTechs, screenshotUrl, phoneNumbers] = await Promise.all([
    resolveDnsRecords(domain),
    fetchSubdomains(domain),
    getSslInfo(domain),
    getHttpSecurityHeaders(domain),
    detectTechnologiesFromHttp(domain),
    fetchScreenshotUrl(domain),
    extractPhoneNumbers(domain),
  ]);

  const ipAddress = dnsRecords.find(r => r.type === "A")?.value;

  // Query Shodan, ipapi and blacklists in parallel once we have the IP
  const [shodan, ipInfo, blacklistResults] = await Promise.all([
    ipAddress ? queryShodan(ipAddress)      : Promise.resolve(null),
    ipAddress ? getIpInfo(ipAddress)        : Promise.resolve({}),
    ipAddress ? checkBlacklists(ipAddress)  : Promise.resolve([]),
  ]);

  // Enrich subdomains with IPs and HTTP status
  const enrichedSubdomains = await Promise.all(
    subdomains.slice(0, 30).map(async (sub) => {
      // 1) DNS resolution
      let ip: string | undefined;
      let dnsOk = false;
      try {
        const ips = await dns.resolve4(sub.name);
        ip = ips[0]; dnsOk = true;
      } catch {
        try { await dns.resolve6(sub.name); dnsOk = true; } catch {
          try { await dns.resolveCname(sub.name); dnsOk = true; } catch {}
        }
      }
      if (!dnsOk) return { ...sub, status: "inactive" as const };

      // 2) HTTP reachability check — only mark not_found if HTTPS connects and returns 404/410.
      //    If HTTPS throws (SSL mismatch, connection refused) → active (service exists, just no web).
      //    If HTTP 404 without a successful HTTPS → active (could be mail/DNS/other non-web service).
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), 5000);
        let httpsOk = false;
        let status = 0;
        try {
          const r = await fetch(`https://${sub.name}`, {
            method: "HEAD", signal: ctrl.signal, redirect: "follow",
            headers: { "User-Agent": "Mozilla/5.0 (compatible; OSINTBot/1.0)" },
          });
          httpsOk = true;
          status = r.status;
        } catch {
          // HTTPS failed (SSL error, refused, etc.) — try plain HTTP
          try {
            const r2 = await fetch(`http://${sub.name}`, {
              method: "HEAD", signal: ctrl.signal, redirect: "follow",
              headers: { "User-Agent": "Mozilla/5.0 (compatible; OSINTBot/1.0)" },
            });
            // Only count as not_found if HTTP also succeeds and explicitly says 404/410
            httpsOk = false; status = r2.status;
          } catch { /* both protocols failed — treat as active (firewall / non-HTTP service) */ }
        }
        clearTimeout(t);
        // not_found only when HTTPS connected and returned 404/410
        if (httpsOk && (status === 404 || status === 410)) {
          return { ...sub, ip, status: "not_found" as const };
        }
      } catch { /* outer guard — treat as active */ }

      return { ...sub, ip, status: "active" as const };
    })
  );

  // Technologies: DNS/SSL base + HTTP fingerprint + Shodan banner enrichment
  const baseTechs    = detectTechnologies(domain, dnsRecords, ssl);
  const shodanTechs_ = shodan ? shodanTechs(shodan) : [];
  // Merge: deduplicate by name
  const techNames = new Set(baseTechs.map(t => t.name.toLowerCase()));
  const afterHttp = [...baseTechs, ...httpTechs.filter(t => !techNames.has(t.name.toLowerCase()))];
  const afterHttpNames = new Set(afterHttp.map(t => t.name.toLowerCase()));
  const technologies = [...afterHttp, ...shodanTechs_.filter(t => !afterHttpNames.has(t.name.toLowerCase()))];

  // Open ports: real Shodan data when available, otherwise minimal defaults
  let openPorts: OpenPort[];
  if (shodan && ((shodan.ports?.length ?? 0) > 0 || (shodan.data?.length ?? 0) > 0)) {
    openPorts = shodanToOpenPorts(shodan);
    logger.info({ domain, portCount: openPorts.length }, "Shodan port data loaded");
  } else {
    // Graceful fallback: only add 80/443 as confirmed
    openPorts = [
      { port: 80,  service: "HTTP",  risk: "low" },
      { port: 443, service: "HTTPS", risk: "low" },
    ];
    logger.info({ domain }, "Shodan returned no data — using defaults");
  }

  // Security checks: base + Shodan enrichment
  const baseChecks = buildBaseSecurityChecks(dnsRecords, ssl);
  const securityChecks = shodan ? shodanSecurityChecks(shodan, baseChecks) : baseChecks;

  const riskScore      = computeRiskScore(securityChecks, ssl);
  const emailAddresses = generateEmailPatterns(domain);
  const { nodes: graphNodes, edges: graphEdges } = buildGraph(domain, ipAddress, enrichedSubdomains, dnsRecords);
  const cloudInfrastructure = detectCloudInfrastructure(dnsRecords);
  const scoreBreakdown = buildScoreBreakdown(securityChecks, ssl, httpSecurityHeaders);

  // Shared hosting: prefer Shodan hostnames for the IP
  const sharedHosting: string[] = shodan?.hostnames
    ? shodan.hostnames.filter(h => h !== domain && h !== `www.${domain}`).slice(0, 20)
    : domain.endsWith(".bel.tr") ? ["Other municipal sites may share this hosting infrastructure."] : [];

  // Shodan extras
  const vulns = shodan?.vulns ? Object.keys(shodan.vulns) : undefined;
  const shodanTags = shodan?.tags ?? undefined;

  // Authoritative location/org: Shodan > ip-api
  const country  = shodan?.country_name ?? (ipInfo as any).country;
  const city     = shodan?.city         ?? (ipInfo as any).city;
  const isp      = shodan?.isp          ?? (ipInfo as any).isp;
  const asn      = shodan?.asn          ?? (ipInfo as any).asn;
  const asnOrg   = shodan?.org          ?? (ipInfo as any).asnOrg;
  const os       = shodan?.os           ?? undefined;

  // Derive hosting type from Shodan tags > ISP/org keywords
  function deriveHostingType(): string | undefined {
    if (shodanTags?.includes("cloud"))       return "Cloud Hosting";
    if (shodanTags?.includes("cdn"))         return "CDN";
    if (shodanTags?.includes("hosting"))     return "Hosting Provider";
    if (shodanTags?.includes("government"))  return "Government";
    if (shodanTags?.includes("education"))   return "Education";
    const orgLower = (asnOrg ?? isp ?? "").toLowerCase();
    if (!orgLower) return undefined;
    if (/amazon|aws/.test(orgLower))          return "Cloud (AWS)";
    if (/microsoft|azure/.test(orgLower))     return "Cloud (Azure)";
    if (/google|gcp/.test(orgLower))          return "Cloud (GCP)";
    if (/cloudflare/.test(orgLower))          return "CDN / Cloudflare";
    if (/akamai|fastly|cdn/.test(orgLower))   return "CDN";
    if (/digitalocean|linode|vultr|hetzner|ovh/.test(orgLower)) return "VPS Hosting";
    if (/hosting|datacenter|data.center|server|coloc/.test(orgLower)) return "Data Center";
    if (/telecom|telekom|isp|internet/.test(orgLower)) return "ISP Network";
    return "Network / ISP";
  }
  const hostingType = deriveHostingType();

  // HIBP breach check (run after other work, best-effort)
  const emailBreaches = await checkEmailBreaches(emailAddresses).catch(() =>
    emailAddresses.map(e => ({ email: e, breachCount: 0, checked: false }))
  );

  return {
    domain,
    analyzedAt,
    ipAddress,
    asn,
    asnOrg,
    country,
    city,
    isp,
    hostingType,
    os,
    dnsRecords,
    subdomains: enrichedSubdomains.length > 0 ? enrichedSubdomains : subdomains,
    technologies,
    ssl,
    securityChecks,
    riskScore,
    emailAddresses,
    openPorts,
    sharedHosting,
    graphNodes,
    graphEdges,
    vulns,
    shodanTags,
    screenshotUrl,
    httpSecurityHeaders,
    cloudInfrastructure,
    emailBreaches,
    scoreBreakdown,
    phoneNumbers: phoneNumbers.length > 0 ? phoneNumbers : undefined,
    blacklistResults: blacklistResults.length > 0 ? blacklistResults : undefined,
  };
}
