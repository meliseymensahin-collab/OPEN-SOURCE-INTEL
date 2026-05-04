import {
  Document,
  Page,
  Text,
  View,
  StyleSheet,
  Font,
} from "@react-pdf/renderer";
import { DomainReport } from "@workspace/api-client-react";

// ── Palette ───────────────────────────────────────────────────────────────────
const C = {
  bg:        "#0d1117",
  surface:   "#161b22",
  border:    "#21262d",
  primary:   "#00e5ff",
  muted:     "#8b949e",
  text:      "#e6edf3",
  green:     "#3fb950",
  amber:     "#d29922",
  orange:    "#f0883e",
  red:       "#f85149",
  white:     "#ffffff",
};

const S = StyleSheet.create({
  page: {
    backgroundColor: C.bg,
    color: C.text,
    fontFamily: "Courier",
    paddingHorizontal: 36,
    paddingVertical: 40,
    fontSize: 9,
  },
  // ── Cover ──────────────────────────────────────────────────────────────────
  coverBand: {
    backgroundColor: C.surface,
    borderBottomWidth: 2,
    borderBottomColor: C.primary,
    marginHorizontal: -36,
    paddingHorizontal: 36,
    paddingVertical: 24,
    marginTop: -40,
    marginBottom: 28,
  },
  coverLabel: {
    fontSize: 8,
    color: C.primary,
    letterSpacing: 3,
    marginBottom: 6,
    fontFamily: "Courier-Bold",
  },
  coverDomain: {
    fontSize: 26,
    fontFamily: "Courier-Bold",
    color: C.white,
    letterSpacing: 1,
    marginBottom: 4,
  },
  coverMeta: {
    fontSize: 8,
    color: C.muted,
    letterSpacing: 1,
  },
  // ── Section ────────────────────────────────────────────────────────────────
  section: {
    marginBottom: 20,
  },
  sectionHeader: {
    flexDirection: "row",
    alignItems: "center",
    borderBottomWidth: 1,
    borderBottomColor: C.border,
    paddingBottom: 5,
    marginBottom: 10,
  },
  sectionTitle: {
    fontFamily: "Courier-Bold",
    fontSize: 8,
    color: C.primary,
    letterSpacing: 2,
  },
  sectionCount: {
    marginLeft: "auto",
    fontSize: 7,
    color: C.muted,
  },
  // ── Grid row ───────────────────────────────────────────────────────────────
  kv2col: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 6,
  },
  kvBox: {
    backgroundColor: C.surface,
    borderWidth: 1,
    borderColor: C.border,
    borderRadius: 3,
    paddingHorizontal: 8,
    paddingVertical: 5,
    width: "47.5%",
  },
  kvLabel: {
    fontSize: 6,
    color: C.muted,
    letterSpacing: 1,
    marginBottom: 2,
    textTransform: "uppercase",
  },
  kvValue: {
    fontSize: 9,
    color: C.text,
    fontFamily: "Courier-Bold",
  },
  // ── Score banner ───────────────────────────────────────────────────────────
  scoreBanner: {
    flexDirection: "row",
    alignItems: "center",
    backgroundColor: C.surface,
    borderWidth: 1,
    borderColor: C.border,
    borderRadius: 4,
    padding: 12,
    marginBottom: 10,
    gap: 16,
  },
  scoreCircle: {
    width: 56,
    height: 56,
    borderRadius: 28,
    borderWidth: 3,
    alignItems: "center",
    justifyContent: "center",
  },
  scoreNumber: {
    fontSize: 22,
    fontFamily: "Courier-Bold",
    textAlign: "center",
  },
  scoreBreakdownGrid: {
    flex: 1,
    gap: 5,
  },
  breakdownRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  breakdownLabel: {
    fontSize: 7,
    color: C.muted,
    width: 90,
    letterSpacing: 0.5,
  },
  breakdownBarBg: {
    flex: 1,
    height: 5,
    backgroundColor: C.border,
    borderRadius: 3,
  },
  breakdownBar: {
    height: 5,
    borderRadius: 3,
  },
  breakdownVal: {
    fontSize: 7,
    color: C.text,
    width: 22,
    textAlign: "right",
    fontFamily: "Courier-Bold",
  },
  // ── Checks ─────────────────────────────────────────────────────────────────
  checksGrid: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 5,
  },
  checkItem: {
    flexDirection: "row",
    alignItems: "flex-start",
    width: "48%",
    backgroundColor: C.surface,
    borderWidth: 1,
    borderRadius: 3,
    paddingHorizontal: 7,
    paddingVertical: 5,
    gap: 5,
  },
  checkDot: {
    width: 6,
    height: 6,
    borderRadius: 3,
    marginTop: 1.5,
    flexShrink: 0,
  },
  checkText: {
    fontSize: 8,
    color: C.text,
    flex: 1,
  },
  checkDesc: {
    fontSize: 6.5,
    color: C.muted,
    marginTop: 1,
  },
  // ── Table ──────────────────────────────────────────────────────────────────
  tableHeader: {
    flexDirection: "row",
    backgroundColor: C.surface,
    borderBottomWidth: 1,
    borderColor: C.border,
    paddingHorizontal: 6,
    paddingVertical: 4,
  },
  tableRow: {
    flexDirection: "row",
    borderBottomWidth: 1,
    borderColor: C.border,
    paddingHorizontal: 6,
    paddingVertical: 4,
  },
  th: {
    fontSize: 6.5,
    color: C.muted,
    fontFamily: "Courier-Bold",
    letterSpacing: 0.5,
  },
  td: {
    fontSize: 8,
    color: C.text,
  },
  tdMuted: {
    fontSize: 7.5,
    color: C.muted,
  },
  // ── Pill badges ────────────────────────────────────────────────────────────
  pillRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 4,
  },
  pill: {
    borderRadius: 10,
    borderWidth: 1,
    paddingHorizontal: 6,
    paddingVertical: 2,
    fontSize: 7.5,
  },
  // ── CVEs ───────────────────────────────────────────────────────────────────
  cveRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingVertical: 3,
    borderBottomWidth: 1,
    borderColor: C.border,
  },
  // ── Footer ─────────────────────────────────────────────────────────────────
  footer: {
    position: "absolute",
    bottom: 18,
    left: 36,
    right: 36,
    flexDirection: "row",
    alignItems: "center",
    borderTopWidth: 1,
    borderColor: C.border,
    paddingTop: 6,
  },
  footerText: {
    fontSize: 6.5,
    color: C.muted,
    letterSpacing: 0.5,
  },
  pageNum: {
    marginLeft: "auto",
    fontSize: 6.5,
    color: C.muted,
  },
});

// ── Helpers ───────────────────────────────────────────────────────────────────
function riskColor(level: string): string {
  switch (level) {
    case "critical": return C.red;
    case "high":     return C.orange;
    case "medium":   return C.amber;
    case "low":      return C.green;
    default:         return C.muted;
  }
}

function statusColor(status: string): string {
  switch (status) {
    case "pass":    return C.green;
    case "fail":    return C.red;
    case "warning": return C.amber;
    default:        return C.muted;
  }
}

function scoreColor(score: number): string {
  if (score >= 80) return C.green;
  if (score >= 60) return C.amber;
  if (score >= 40) return C.orange;
  return C.red;
}

function SectionHeader({ title, count }: { title: string; count?: number }) {
  return (
    <View style={S.sectionHeader}>
      <Text style={S.sectionTitle}>{title}</Text>
      {count !== undefined && <Text style={S.sectionCount}>{count} items</Text>}
    </View>
  );
}

function KVBox({ label, value }: { label: string; value: string }) {
  return (
    <View style={S.kvBox}>
      <Text style={S.kvLabel}>{label}</Text>
      <Text style={S.kvValue}>{value || "—"}</Text>
    </View>
  );
}

function BreakdownBar({ label, value }: { label: string; value: number }) {
  const pct = Math.max(0, Math.min(100, value));
  const color = scoreColor(pct);
  return (
    <View style={S.breakdownRow}>
      <Text style={S.breakdownLabel}>{label}</Text>
      <View style={S.breakdownBarBg}>
        <View style={[S.breakdownBar, { width: `${pct}%`, backgroundColor: color }]} />
      </View>
      <Text style={[S.breakdownVal, { color }]}>{value}</Text>
    </View>
  );
}

// ── Main PDF Document ─────────────────────────────────────────────────────────
export function ReportPDF({ report }: { report: DomainReport }) {
  const scoreCol = scoreColor(report.riskScore.overall);
  const passCnt  = report.securityChecks.filter(c => c.status === "pass").length;
  const failCnt  = report.securityChecks.filter(c => c.status === "fail").length;
  const now      = new Date(report.analyzedAt).toLocaleString();

  return (
    <Document
      title={`OSINT Report — ${report.domain}`}
      author="OSINT Domain Analyzer"
      creator="OSINT Domain Analyzer"
    >
      {/* ── Page 1: Summary + Score + Checks ─────────────────────────────── */}
      <Page size="A4" style={S.page}>
        {/* Cover band */}
        <View style={S.coverBand}>
          <Text style={S.coverLabel}>OSINT // DOMAIN INTELLIGENCE REPORT</Text>
          <Text style={S.coverDomain}>{report.domain}</Text>
          <Text style={S.coverMeta}>ANALYZED: {now}  ·  GENERATED BY OSINT DOMAIN ANALYZER</Text>
        </View>

        {/* Infrastructure summary */}
        <View style={S.section}>
          <SectionHeader title="INFRASTRUCTURE OVERVIEW" />
          <View style={S.kv2col}>
            <KVBox label="IP Address"   value={report.ipAddress ?? ""} />
            <KVBox label="Country"      value={report.country ?? ""} />
            <KVBox label="ISP"          value={report.isp ?? ""} />
            <KVBox label="City"         value={report.city ?? ""} />
            <KVBox label="ASN"          value={report.asn ?? ""} />
            <KVBox label="ASN Org"      value={report.asnOrg ?? ""} />
            <KVBox label="OS Detected"  value={report.os ?? "Unknown"} />
            <KVBox label="Hosting Type" value={report.hostingType ?? "Unknown"} />
          </View>
        </View>

        {/* Risk score */}
        <View style={S.section}>
          <SectionHeader title="RISK SCORE" />
          <View style={S.scoreBanner}>
            <View style={[S.scoreCircle, { borderColor: scoreCol }]}>
              <Text style={[S.scoreNumber, { color: scoreCol }]}>{report.riskScore.overall}</Text>
              <Text style={{ fontSize: 6.5, color: scoreCol, textAlign: "center", letterSpacing: 1 }}>
                {report.riskScore.level.toUpperCase()}
              </Text>
            </View>
            <View style={S.scoreBreakdownGrid}>
              <BreakdownBar label="Network Security"  value={report.riskScore.breakdown.networkSecurity} />
              <BreakdownBar label="DNS Security"      value={report.riskScore.breakdown.dnsSecurity} />
              <BreakdownBar label="Email Security"    value={report.riskScore.breakdown.emailSecurity} />
              <BreakdownBar label="SSL Security"      value={report.riskScore.breakdown.sslSecurity} />
            </View>
          </View>
        </View>

        {/* Security checks */}
        <View style={S.section}>
          <SectionHeader title="SECURITY CHECKS" count={report.securityChecks.length} />
          <View style={{ flexDirection: "row", gap: 12, marginBottom: 8 }}>
            <Text style={{ fontSize: 7.5, color: C.green }}>✓ {passCnt} passed</Text>
            <Text style={{ fontSize: 7.5, color: C.red }}>✗ {failCnt} failed</Text>
          </View>
          <View style={S.checksGrid}>
            {report.securityChecks.map((c, i) => (
              <View key={i} style={[S.checkItem, { borderColor: statusColor(c.status) + "55" }]}>
                <View style={[S.checkDot, { backgroundColor: statusColor(c.status) }]} />
                <View style={{ flex: 1 }}>
                  <Text style={S.checkText}>{c.name}</Text>
                  <Text style={S.checkDesc}>{c.description}</Text>
                </View>
              </View>
            ))}
          </View>
        </View>

        {/* SSL */}
        {report.ssl && (
          <View style={S.section}>
            <SectionHeader title="SSL CERTIFICATE" />
            <View style={S.kv2col}>
              <KVBox label="Issuer"         value={report.ssl.issuer ?? ""} />
              <KVBox label="Grade"          value={report.ssl.grade ?? "N/A"} />
              <KVBox label="Valid From"     value={report.ssl.validFrom ?? ""} />
              <KVBox label="Valid To"       value={report.ssl.validTo ?? ""} />
              {report.ssl.daysRemaining !== undefined && (
                <KVBox label="Days Remaining" value={String(report.ssl.daysRemaining)} />
              )}
            </View>
          </View>
        )}

        {/* Footer */}
        <View style={S.footer} fixed>
          <Text style={S.footerText}>OSINT DOMAIN ANALYZER  ·  CONFIDENTIAL</Text>
          <Text style={S.pageNum} render={({ pageNumber, totalPages }) => `${pageNumber} / ${totalPages}`} />
        </View>
      </Page>

      {/* ── Page 2: Ports + CVEs + Subdomains ────────────────────────────── */}
      <Page size="A4" style={S.page}>

        {/* Open ports */}
        {report.openPorts.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="OPEN PORTS & SERVICES" count={report.openPorts.length} />
            <View style={S.tableHeader}>
              <Text style={[S.th, { width: 40 }]}>PORT</Text>
              <Text style={[S.th, { width: 60 }]}>SERVICE</Text>
              <Text style={[S.th, { width: 50 }]}>RISK</Text>
              <Text style={[S.th, { width: 90 }]}>PRODUCT / VERSION</Text>
              <Text style={[S.th, { flex: 1 }]}>BANNER</Text>
            </View>
            {report.openPorts.map((p, i) => (
              <View key={i} style={S.tableRow}>
                <Text style={[S.td, { width: 40, color: C.primary, fontFamily: "Courier-Bold" }]}>{p.port}</Text>
                <Text style={[S.td, { width: 60 }]}>{p.service}</Text>
                <Text style={[S.td, { width: 50, color: riskColor(p.risk) }]}>{p.risk.toUpperCase()}</Text>
                <Text style={[S.tdMuted, { width: 90 }]}>{p.product ? `${p.product} ${p.version ?? ""}`.trim() : "—"}</Text>
                <Text style={[S.tdMuted, { flex: 1 }]}>{p.banner ? p.banner.slice(0, 60) : "—"}</Text>
              </View>
            ))}
          </View>
        )}

        {/* CVEs */}
        {report.vulns && report.vulns.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="CVE VULNERABILITIES" count={report.vulns.length} />
            <View style={{ backgroundColor: C.surface, borderWidth: 1, borderColor: C.red + "55", borderRadius: 4, padding: 8 }}>
              <View style={S.pillRow}>
                {report.vulns.map((cve, i) => (
                  <View key={i} style={[S.pill, { borderColor: C.red + "66", backgroundColor: C.red + "11" }]}>
                    <Text style={{ fontSize: 7.5, color: C.red, fontFamily: "Courier-Bold" }}>{cve}</Text>
                  </View>
                ))}
              </View>
            </View>
          </View>
        )}

        {/* Subdomains */}
        {report.subdomains.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="DISCOVERED SUBDOMAINS" count={report.subdomains.length} />
            <View style={S.tableHeader}>
              <Text style={[S.th, { flex: 1 }]}>SUBDOMAIN</Text>
              <Text style={[S.th, { width: 100 }]}>IP ADDRESS</Text>
              <Text style={[S.th, { width: 70 }]}>SOURCE</Text>
            </View>
            {report.subdomains.slice(0, 40).map((s, i) => (
              <View key={i} style={S.tableRow}>
                <Text style={[S.td, { flex: 1 }]}>{s.name}</Text>
                <Text style={[S.tdMuted, { width: 100 }]}>{s.ip ?? "—"}</Text>
                <Text style={[S.tdMuted, { width: 70 }]}>{s.source}</Text>
              </View>
            ))}
            {report.subdomains.length > 40 && (
              <View style={{ padding: 6 }}>
                <Text style={{ fontSize: 7, color: C.muted }}>… and {report.subdomains.length - 40} more</Text>
              </View>
            )}
          </View>
        )}

        {/* Footer */}
        <View style={S.footer} fixed>
          <Text style={S.footerText}>OSINT DOMAIN ANALYZER  ·  CONFIDENTIAL</Text>
          <Text style={S.pageNum} render={({ pageNumber, totalPages }) => `${pageNumber} / ${totalPages}`} />
        </View>
      </Page>

      {/* ── Page 3: DNS + Technologies + Emails ──────────────────────────── */}
      <Page size="A4" style={S.page}>

        {/* DNS Records */}
        {report.dnsRecords.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="DNS RECORDS" count={report.dnsRecords.length} />
            <View style={S.tableHeader}>
              <Text style={[S.th, { width: 50 }]}>TYPE</Text>
              <Text style={[S.th, { flex: 1 }]}>VALUE</Text>
              <Text style={[S.th, { width: 50 }]}>TTL</Text>
            </View>
            {report.dnsRecords.map((r, i) => (
              <View key={i} style={S.tableRow}>
                <Text style={[S.td, { width: 50, color: C.primary, fontFamily: "Courier-Bold" }]}>{r.type}</Text>
                <Text style={[S.td, { flex: 1 }]}>{r.value}</Text>
                <Text style={[S.tdMuted, { width: 50 }]}>{r.ttl ?? "—"}</Text>
              </View>
            ))}
          </View>
        )}

        {/* Technologies */}
        {report.technologies.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="DETECTED TECHNOLOGIES" count={report.technologies.length} />
            <View style={S.kv2col}>
              {report.technologies.map((t, i) => (
                <View key={i} style={S.kvBox}>
                  <Text style={S.kvLabel}>{t.category}</Text>
                  <Text style={S.kvValue}>{t.name}{t.version ? ` ${t.version}` : ""}</Text>
                </View>
              ))}
            </View>
          </View>
        )}

        {/* Emails */}
        {report.emailAddresses.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="EXPOSED EMAIL ADDRESSES" count={report.emailAddresses.length} />
            <View style={S.pillRow}>
              {report.emailAddresses.map((e, i) => (
                <View key={i} style={[S.pill, { borderColor: C.amber + "66", backgroundColor: C.amber + "11" }]}>
                  <Text style={{ fontSize: 7.5, color: C.amber }}>{e}</Text>
                </View>
              ))}
            </View>
          </View>
        )}

        {/* Shared hosting */}
        {report.sharedHosting.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="SHARED HOSTING NEIGHBORS" count={report.sharedHosting.length} />
            <View style={S.pillRow}>
              {report.sharedHosting.slice(0, 30).map((h, i) => (
                <View key={i} style={[S.pill, { borderColor: C.border, backgroundColor: C.surface }]}>
                  <Text style={{ fontSize: 7.5, color: C.muted }}>{h}</Text>
                </View>
              ))}
            </View>
          </View>
        )}

        {/* Shodan tags */}
        {report.shodanTags && report.shodanTags.length > 0 && (
          <View style={S.section}>
            <SectionHeader title="SHODAN INTELLIGENCE TAGS" />
            <View style={S.pillRow}>
              {report.shodanTags.map((t, i) => (
                <View key={i} style={[S.pill, { borderColor: C.primary + "55", backgroundColor: C.primary + "11" }]}>
                  <Text style={{ fontSize: 7.5, color: C.primary }}>{t}</Text>
                </View>
              ))}
            </View>
          </View>
        )}

        {/* Footer */}
        <View style={S.footer} fixed>
          <Text style={S.footerText}>OSINT DOMAIN ANALYZER  ·  CONFIDENTIAL</Text>
          <Text style={S.pageNum} render={({ pageNumber, totalPages }) => `${pageNumber} / ${totalPages}`} />
        </View>
      </Page>
    </Document>
  );
}
