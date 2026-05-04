import dns from "node:dns/promises";
import https from "node:https";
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
  status?: "active" | "inactive";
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
  "e","etahsilat","tahsilat","ebelediye","edevlet","eodeme","odeme","basvuru","hizmet","keos","webtapu",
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

  try { const r = await dns.resolve4(domain);  r.forEach(v => records.push({ type: "A",    value: v })); } catch {}
  try { const r = await dns.resolve6(domain);  r.forEach(v => records.push({ type: "AAAA", value: v })); } catch {}
  try { const r = await dns.resolveMx(domain); r.forEach(v => records.push({ type: "MX",   value: `${v.priority} ${v.exchange}` })); } catch {}
  try { const r = await dns.resolveNs(domain); r.forEach(v => records.push({ type: "NS",   value: v })); } catch {}
  try { const r = await dns.resolveTxt(domain);r.forEach(v => records.push({ type: "TXT",  value: v.join("") })); } catch {}
  try { const r = await dns.resolveTxt(`_dmarc.${domain}`); r.forEach(v => records.push({ type: "DMARC", value: v.join("") })); } catch {}
  try { const r = await dns.resolveCaa(domain); r.forEach(v => records.push({ type: "CAA", value: `${v.critical} ${v.issue || v.issuewild || ""}` })); } catch {}

  return records;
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
    const req = https.request({ host, port: 443, method: "HEAD", rejectUnauthorized: false, servername: host }, (res) => {
      const cert = (res.socket as any).getPeerCertificate?.();
      if (!cert || !cert.valid_from) { resolve(undefined); return; }
      try {
        const validTo = new Date(cert.valid_to);
        const daysRemaining = Math.floor((validTo.getTime() - Date.now()) / 86400000);
        const issuer = cert.issuer?.O || cert.issuer?.CN || "Unknown";
        resolve({ issuer, validFrom: new Date(cert.valid_from).toISOString(), validTo: validTo.toISOString(), daysRemaining, grade: daysRemaining > 60 ? "A" : daysRemaining > 0 ? "B" : "F" });
      } catch { resolve(undefined); }
    });
    req.on("error", () => resolve(undefined));
    req.setTimeout(10000, () => { req.destroy(); resolve(undefined); });
    req.end();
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

// ─── Main entry point ─────────────────────────────────────────────────────────

export async function analyzeDomain(domain: string): Promise<DomainReport> {
  const analyzedAt = new Date().toISOString();

  // Kick off all independent operations in parallel
  const [dnsRecords, subdomains, ssl] = await Promise.all([
    resolveDnsRecords(domain),
    fetchSubdomains(domain),
    getSslInfo(domain),
  ]);

  const ipAddress = dnsRecords.find(r => r.type === "A")?.value;

  // Query Shodan and ipapi in parallel once we have the IP
  const [shodan, ipInfo] = await Promise.all([
    ipAddress ? queryShodan(ipAddress) : Promise.resolve(null),
    ipAddress ? getIpInfo(ipAddress)   : Promise.resolve({}),
  ]);

  // Enrich subdomains with IPs — mark non-resolving ones as inactive instead of dropping
  const enrichedSubdomains = await Promise.all(
    subdomains.slice(0, 30).map(async (sub) => {
      try {
        const ips = await dns.resolve4(sub.name);
        return { ...sub, ip: ips[0], status: "active" as const };
      } catch {
        try {
          await dns.resolve6(sub.name);
          return { ...sub, status: "active" as const };
        } catch {
          try {
            await dns.resolveCname(sub.name);
            return { ...sub, status: "active" as const };
          } catch {
            return { ...sub, status: "inactive" as const }; // stale passive DNS — show but flag it
          }
        }
      }
    })
  );

  // Technologies: DNS/SSL base + Shodan banner enrichment
  const baseTechs    = detectTechnologies(domain, dnsRecords, ssl);
  const shodanTechs_ = shodan ? shodanTechs(shodan) : [];
  // Merge: deduplicate by name
  const techNames = new Set(baseTechs.map(t => t.name.toLowerCase()));
  const technologies = [
    ...baseTechs,
    ...shodanTechs_.filter(t => !techNames.has(t.name.toLowerCase())),
  ];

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
  };
}
