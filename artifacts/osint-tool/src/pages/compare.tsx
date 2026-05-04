import { useState } from "react";
import { useLocation } from "wouter";
import {
  ArrowLeft, GitCompare, Shield, Network, Globe, AlertTriangle,
  CheckCircle, XCircle, Plus, Minus, Equal, Bug, ChevronDown
} from "lucide-react";
import {
  useGetAnalysisHistory,
  useGetAnalysisById,
  getGetAnalysisByIdQueryKey,
  DomainReport,
  getGetAnalysisHistoryQueryKey,
} from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

type HistoryItem = { id: number; domain: string; analyzedAt: string; riskLevel: string; overallScore: number };

function getRiskColor(level: string) {
  switch (level) {
    case "critical": return "text-destructive bg-destructive/20 border-destructive/50";
    case "high":     return "text-orange-500 bg-orange-500/20 border-orange-500/50";
    case "medium":   return "text-amber-500 bg-amber-500/20 border-amber-500/50";
    case "low":      return "text-green-500 bg-green-500/20 border-green-500/50";
    default:         return "text-muted-foreground bg-muted border-border";
  }
}

function ScoreIndicator({ label, a, b }: { label: string; a: number; b: number }) {
  const diff = b - a;
  const color = diff > 0 ? "text-green-500" : diff < 0 ? "text-destructive" : "text-muted-foreground";
  return (
    <div className="flex items-center justify-between py-2 border-b border-border/40 last:border-0">
      <span className="font-mono text-xs text-muted-foreground uppercase tracking-wider">{label}</span>
      <div className="flex items-center gap-3">
        <span className="font-mono text-sm w-8 text-right">{a}</span>
        <span className={`font-mono text-xs font-bold ${color}`}>
          {diff > 0 ? `+${diff}` : diff === 0 ? "=" : diff}
        </span>
        <span className="font-mono text-sm w-8 text-right">{b}</span>
      </div>
    </div>
  );
}

function SetDiff<T extends string>({
  label, setA, setB, icon
}: { label: string; setA: T[]; setB: T[]; icon: React.ReactNode }) {
  const added   = setB.filter(x => !setA.includes(x));
  const removed = setA.filter(x => !setB.includes(x));
  const same    = setA.filter(x => setB.includes(x));

  if (added.length === 0 && removed.length === 0 && same.length === 0) return null;

  return (
    <div className="space-y-2">
      <h4 className="text-xs font-mono uppercase tracking-widest text-muted-foreground flex items-center gap-2">
        {icon} {label}
        <span className="ml-auto flex gap-2">
          {added.length > 0 && <Badge className="bg-green-500/20 text-green-500 border-green-500/30 font-mono text-[10px]">+{added.length} new</Badge>}
          {removed.length > 0 && <Badge className="bg-destructive/20 text-destructive border-destructive/30 font-mono text-[10px]">-{removed.length} gone</Badge>}
        </span>
      </h4>
      <div className="space-y-1">
        {added.map((item, i) => (
          <div key={`a-${i}`} className="flex items-center gap-2 px-3 py-1.5 rounded bg-green-500/10 border border-green-500/20 font-mono text-xs text-green-400">
            <Plus className="w-3 h-3 shrink-0" /> {item}
          </div>
        ))}
        {removed.map((item, i) => (
          <div key={`r-${i}`} className="flex items-center gap-2 px-3 py-1.5 rounded bg-destructive/10 border border-destructive/20 font-mono text-xs text-destructive line-through opacity-70">
            <Minus className="w-3 h-3 shrink-0" /> {item}
          </div>
        ))}
        {same.slice(0, 5).map((item, i) => (
          <div key={`s-${i}`} className="flex items-center gap-2 px-3 py-1.5 rounded bg-muted/30 border border-border/30 font-mono text-xs text-muted-foreground">
            <Equal className="w-3 h-3 shrink-0" /> {item}
          </div>
        ))}
        {same.length > 5 && (
          <div className="px-3 py-1 font-mono text-xs text-muted-foreground opacity-50">… and {same.length - 5} unchanged</div>
        )}
      </div>
    </div>
  );
}

function ScanSelector({
  label, selected, onSelect, history, disabled
}: {
  label: string;
  selected: HistoryItem | null;
  onSelect: (item: HistoryItem) => void;
  history: HistoryItem[];
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <button
        onClick={() => !disabled && setOpen(o => !o)}
        className={`w-full flex items-center justify-between p-4 rounded-lg border font-mono text-sm transition-colors ${
          selected
            ? "border-primary/50 bg-primary/5 text-foreground"
            : "border-border bg-card text-muted-foreground hover:border-primary/30"
        } ${disabled ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
      >
        <div className="text-left">
          <div className="text-xs uppercase tracking-wider text-muted-foreground mb-1">{label}</div>
          {selected ? (
            <div className="flex items-center gap-2">
              <span className="font-bold text-foreground">{selected.domain}</span>
              <Badge variant="outline" className={`text-[10px] uppercase ${getRiskColor(selected.riskLevel)}`}>{selected.riskLevel}</Badge>
              <span className="text-xs text-muted-foreground">{new Date(selected.analyzedAt).toLocaleDateString()}</span>
            </div>
          ) : (
            <span>Select a scan…</span>
          )}
        </div>
        <ChevronDown className={`w-4 h-4 shrink-0 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>

      {open && (
        <div className="absolute z-50 top-full mt-1 w-full rounded-lg border border-border bg-card shadow-2xl overflow-hidden">
          {history.map(item => (
            <button
              key={item.id}
              onClick={() => { onSelect(item); setOpen(false); }}
              className="w-full flex items-center justify-between px-4 py-3 text-left hover:bg-muted/50 transition-colors border-b border-border/30 last:border-0 font-mono text-sm"
            >
              <div className="flex items-center gap-2">
                <span className="font-medium">{item.domain}</span>
                <Badge variant="outline" className={`text-[10px] uppercase ${getRiskColor(item.riskLevel)}`}>{item.riskLevel}</Badge>
              </div>
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <span>Score: {item.overallScore}</span>
                <span>{new Date(item.analyzedAt).toLocaleDateString()}</span>
              </div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function ReportLoader({ id, children }: { id: number | null; children: (r: DomainReport) => React.ReactNode }) {
  const { data, isLoading, isError } = useGetAnalysisById(id ?? 0, {
    query: { enabled: id !== null, queryKey: getGetAnalysisByIdQueryKey(id ?? 0) },
  });
  if (!id) return null;
  if (isLoading) return (
    <div className="space-y-3">
      <Skeleton className="h-24 w-full" />
      <Skeleton className="h-16 w-full" />
      <Skeleton className="h-16 w-full" />
    </div>
  );
  if (isError || !data) return (
    <div className="p-6 border border-dashed border-destructive/30 rounded text-center font-mono text-sm text-muted-foreground">
      Failed to load analysis data.
    </div>
  );
  return <>{children(data)}</>;
}

export default function Compare() {
  const [, setLocation] = useLocation();
  const [scanA, setScanA] = useState<HistoryItem | null>(null);
  const [scanB, setScanB] = useState<HistoryItem | null>(null);

  const { data: historyData, isLoading: historyLoading } = useGetAnalysisHistory({
    query: { queryKey: getGetAnalysisHistoryQueryKey() },
  });

  const { data: reportA } = useGetAnalysisById(scanA?.id ?? 0, { query: { enabled: !!scanA, queryKey: getGetAnalysisByIdQueryKey(scanA?.id ?? 0) } });
  const { data: reportB } = useGetAnalysisById(scanB?.id ?? 0, { query: { enabled: !!scanB, queryKey: getGetAnalysisByIdQueryKey(scanB?.id ?? 0) } });

  const history = historyData?.items ?? [];
  const canCompare = !!reportA && !!reportB;

  const subdomainNamesA = reportA?.subdomains.map(s => s.name) ?? [];
  const subdomainNamesB = reportB?.subdomains.map(s => s.name) ?? [];
  const portKeysA = reportA?.openPorts.map(p => `${p.port}/${p.service.toUpperCase()}`) ?? [];
  const portKeysB = reportB?.openPorts.map(p => `${p.port}/${p.service.toUpperCase()}`) ?? [];
  const vulnsA = reportA?.vulns ?? [];
  const vulnsB = reportB?.vulns ?? [];
  const checksPassA = reportA?.securityChecks.filter(c => c.status === "pass").map(c => c.name) ?? [];
  const checksPassB = reportB?.securityChecks.filter(c => c.status === "pass").map(c => c.name) ?? [];

  return (
    <div className="min-h-screen bg-background text-foreground pb-20">
      <div className="border-b border-border bg-card/50 backdrop-blur sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 h-14 flex items-center justify-between">
          <Button variant="ghost" size="sm" onClick={() => setLocation("/")} className="font-mono text-muted-foreground hover:text-primary">
            <ArrowLeft className="w-4 h-4 mr-2" />
            HOME
          </Button>
          <div className="font-mono font-bold text-sm tracking-widest text-primary/80">
            OSINT // SCAN DIFF
          </div>
          <div className="w-24" />
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 pt-8 space-y-8">
        <div className="space-y-2">
          <h1 className="text-3xl font-bold font-mono flex items-center gap-3">
            <GitCompare className="w-8 h-8 text-primary" />
            Historical Scan Comparison
          </h1>
          <p className="text-muted-foreground font-mono text-sm">
            Select two past scans to compare changes in ports, subdomains, CVEs and risk scores.
          </p>
        </div>

        {historyLoading ? (
          <div className="space-y-3"><Skeleton className="h-16 w-full" /><Skeleton className="h-16 w-full" /></div>
        ) : history.length < 2 ? (
          <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
            You need at least two saved scans to compare. Run more analyses first.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <ScanSelector label="Baseline (older)" selected={scanA} onSelect={setScanA} history={history} />
            <ScanSelector label="Current (newer)" selected={scanB} onSelect={setScanB} history={history} disabled={!scanA} />
          </div>
        )}

        {canCompare && reportA && reportB && (
          <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-500">
            {/* Risk Score Banner */}
            <div className="grid grid-cols-3 gap-4 items-center">
              <Card className="border-border bg-card/50">
                <CardContent className="p-6 text-center space-y-2">
                  <div className="text-xs font-mono uppercase tracking-wider text-muted-foreground">{scanA!.domain}</div>
                  <div className={`text-5xl font-bold font-mono ${
                    reportA.riskScore.overall > 80 ? "text-green-500" :
                    reportA.riskScore.overall > 60 ? "text-amber-500" : "text-destructive"
                  }`}>{reportA.riskScore.overall}</div>
                  <Badge variant="outline" className={`uppercase text-xs ${getRiskColor(reportA.riskScore.level)}`}>{reportA.riskScore.level}</Badge>
                  <div className="text-xs text-muted-foreground font-mono">{new Date(reportA.analyzedAt).toLocaleDateString()}</div>
                </CardContent>
              </Card>

              <div className="flex flex-col items-center gap-2">
                <div className={`text-2xl font-bold font-mono ${
                  reportB.riskScore.overall - reportA.riskScore.overall > 0 ? "text-green-500" :
                  reportB.riskScore.overall - reportA.riskScore.overall < 0 ? "text-destructive" : "text-muted-foreground"
                }`}>
                  {reportB.riskScore.overall - reportA.riskScore.overall > 0 ? "+" : ""}
                  {reportB.riskScore.overall - reportA.riskScore.overall}
                </div>
                <div className="text-xs font-mono text-muted-foreground uppercase">overall score</div>
              </div>

              <Card className="border-border bg-card/50">
                <CardContent className="p-6 text-center space-y-2">
                  <div className="text-xs font-mono uppercase tracking-wider text-muted-foreground">{scanB!.domain}</div>
                  <div className={`text-5xl font-bold font-mono ${
                    reportB.riskScore.overall > 80 ? "text-green-500" :
                    reportB.riskScore.overall > 60 ? "text-amber-500" : "text-destructive"
                  }`}>{reportB.riskScore.overall}</div>
                  <Badge variant="outline" className={`uppercase text-xs ${getRiskColor(reportB.riskScore.level)}`}>{reportB.riskScore.level}</Badge>
                  <div className="text-xs text-muted-foreground font-mono">{new Date(reportB.analyzedAt).toLocaleDateString()}</div>
                </CardContent>
              </Card>
            </div>

            {/* Score Breakdown */}
            <Card className="border-border bg-card/50">
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center gap-2">
                  <Shield className="w-4 h-4" /> RISK SCORE BREAKDOWN
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-1">
                <ScoreIndicator label="Network Security"  a={reportA.riskScore.breakdown.networkSecurity} b={reportB.riskScore.breakdown.networkSecurity} />
                <ScoreIndicator label="DNS Security"      a={reportA.riskScore.breakdown.dnsSecurity}     b={reportB.riskScore.breakdown.dnsSecurity} />
                <ScoreIndicator label="Email Security"    a={reportA.riskScore.breakdown.emailSecurity}   b={reportB.riskScore.breakdown.emailSecurity} />
                <ScoreIndicator label="SSL Security"      a={reportA.riskScore.breakdown.sslSecurity}     b={reportB.riskScore.breakdown.sslSecurity} />
              </CardContent>
            </Card>

            {/* Diffs */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary">OPEN PORTS</CardTitle>
                </CardHeader>
                <CardContent>
                  <SetDiff
                    label="Ports"
                    setA={portKeysA}
                    setB={portKeysB}
                    icon={<Network className="w-3 h-3" />}
                  />
                </CardContent>
              </Card>

              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary">SUBDOMAINS</CardTitle>
                </CardHeader>
                <CardContent>
                  <SetDiff
                    label="Subdomains"
                    setA={subdomainNamesA}
                    setB={subdomainNamesB}
                    icon={<Globe className="w-3 h-3" />}
                  />
                </CardContent>
              </Card>

              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary">SECURITY CHECKS</CardTitle>
                </CardHeader>
                <CardContent>
                  <SetDiff
                    label="Passing Checks"
                    setA={checksPassA}
                    setB={checksPassB}
                    icon={<CheckCircle className="w-3 h-3" />}
                  />
                </CardContent>
              </Card>

              {(vulnsA.length > 0 || vulnsB.length > 0) && (
                <Card className="border-destructive/30 bg-destructive/5">
                  <CardHeader>
                    <CardTitle className="text-sm font-mono tracking-widest text-destructive">CVE VULNERABILITIES</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <SetDiff
                      label="CVEs"
                      setA={vulnsA as string[]}
                      setB={vulnsB as string[]}
                      icon={<Bug className="w-3 h-3" />}
                    />
                  </CardContent>
                </Card>
              )}
            </div>

            {/* OS / IP changes */}
            <Card className="border-border bg-card/50">
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary">INFRASTRUCTURE CHANGES</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 font-mono text-sm">
                  {[
                    { label: "IP Address", a: reportA.ipAddress, b: reportB.ipAddress },
                    { label: "Country",    a: reportA.country,   b: reportB.country },
                    { label: "ISP",        a: reportA.isp,       b: reportB.isp },
                    { label: "OS",         a: reportA.os,        b: reportB.os },
                  ].map(({ label, a, b }) => (
                    <div key={label} className="space-y-1">
                      <div className="text-xs text-muted-foreground uppercase tracking-wider">{label}</div>
                      <div className={a !== b ? "text-amber-500" : "text-muted-foreground"}>
                        {a || "—"}
                      </div>
                      {a !== b && (
                        <div className="text-green-400 text-xs">→ {b || "—"}</div>
                      )}
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
