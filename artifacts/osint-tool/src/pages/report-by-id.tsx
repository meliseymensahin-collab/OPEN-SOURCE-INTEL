import { useState } from "react";
import { useRoute, useLocation } from "wouter";
import {
  Shield, AlertTriangle, CheckCircle, XCircle, Download,
  Globe, Server, Database, Lock, Mail, Activity,
  Network, ArrowLeft, Cpu, Bug, Tag,
  ExternalLink, Terminal, AlertOctagon, Info, Loader2,
  Cloud, Camera, ListChecks, ShieldAlert, ShieldCheck, Flame
} from "lucide-react";
import { PDFDownloadLink } from "@react-pdf/renderer";
import { ReportPDF } from "@/components/ReportPDF";
import { SecurityRadar } from "@/components/SecurityRadar";
import {
  useGetAnalysisById,
  getGetAnalysisByIdQueryKey,
  useGetCveDetail,
  getGetCveDetailQueryKey,
  DomainReport,
  DomainReportOpenPortsItem,
  SecurityCheckStatus,
  RiskScoreLevel,
  DomainReportOpenPortsItemRisk,
  HttpSecurityHeader,
  CloudService,
  EmailBreach,
  ScoreBreakdownItem
} from "@workspace/api-client-react";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription } from "@/components/ui/sheet";
import { useQueryClient } from "@tanstack/react-query";

export default function ReportById() {
  const [, params] = useRoute("/report/id/:id");
  const [, setLocation] = useLocation();
  const id = parseInt(params?.id ?? "0", 10);

  const [selectedPort, setSelectedPort] = useState<DomainReportOpenPortsItem | null>(null);
  const [selectedCve, setSelectedCve] = useState<string | null>(null);
  const queryClient = useQueryClient();

  const { data: report, isLoading, isError } = useGetAnalysisById(id, {
    query: { enabled: !isNaN(id) && id > 0, staleTime: Infinity, queryKey: getGetAnalysisByIdQueryKey(id) }
  });

  const cveQuery = useGetCveDetail(selectedCve ?? "", {
    query: { enabled: !!selectedCve, queryKey: getGetCveDetailQueryKey(selectedCve ?? "") }
  });

  const pdfFilename = report
    ? `osint-${report.domain}-${new Date(report.analyzedAt).toISOString().slice(0, 10)}.pdf`
    : "osint-report.pdf";

  const getRiskColor = (level: RiskScoreLevel | string) => {
    switch (level) {
      case 'critical': return 'text-red-900 bg-red-200 border-red-400';
      case 'high':     return 'text-orange-900 bg-orange-200 border-orange-400';
      case 'medium':   return 'text-amber-950 bg-amber-200 border-amber-500';
      case 'low':      return 'text-green-900 bg-green-200 border-green-400';
      default: return 'text-gray-700 bg-gray-200 border-gray-400';
    }
  };

  const getStatusIcon = (status: SecurityCheckStatus) => {
    switch (status) {
      case 'pass':    return <CheckCircle className="w-5 h-5 text-green-600" />;
      case 'fail':    return <XCircle className="w-5 h-5 text-red-600" />;
      case 'warning': return <AlertTriangle className="w-5 h-5 text-amber-700" />;
      default:        return <Shield className="w-5 h-5 text-muted-foreground" />;
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity?.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-200 text-red-900 border-red-400';
      case 'HIGH':     return 'bg-orange-200 text-orange-900 border-orange-400';
      case 'MEDIUM':   return 'bg-amber-200 text-amber-950 border-amber-500';
      case 'LOW':      return 'bg-green-200 text-green-900 border-green-400';
      default:         return 'bg-gray-200 text-gray-700 border-gray-400';
    }
  };

  if (isLoading) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="text-center space-y-4">
          <Loader2 className="w-10 h-10 text-primary animate-spin mx-auto" />
          <p className="font-mono text-muted-foreground">Loading report...</p>
        </div>
      </div>
    );
  }

  if (isError || !report) {
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="text-center space-y-4">
          <AlertTriangle className="w-10 h-10 text-amber-700 mx-auto" />
          <p className="font-mono text-muted-foreground">Report not found.</p>
          <Button variant="outline" onClick={() => setLocation("/")} className="font-mono">
            <ArrowLeft className="w-4 h-4 mr-2" />
            Home
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-background text-foreground pb-20 print-ready">
      {/* Top Nav */}
      <div className="border-b border-border bg-card/50 backdrop-blur sticky top-0 z-50 no-print">
        <div className="max-w-7xl mx-auto px-4 h-14 flex items-center justify-between">
          <Button variant="ghost" size="sm" onClick={() => setLocation('/')} className="font-mono text-muted-foreground hover:text-primary">
            <ArrowLeft className="w-4 h-4 mr-2" />
            BACK
          </Button>
          <div className="font-mono font-bold text-sm tracking-widest text-primary/80">
            OSINT // DOMAIN REPORT
          </div>
          <PDFDownloadLink document={<ReportPDF report={report} />} fileName={pdfFilename} className="inline-flex">
            {({ loading }) => (
              <Button variant="outline" size="sm" disabled={loading} className="font-mono border-primary/30 hover:bg-primary/10 hover:text-primary disabled:opacity-50">
                {loading ? <><Loader2 className="w-4 h-4 mr-2 animate-spin" />BUILDING…</> : <><Download className="w-4 h-4 mr-2" />EXPORT PDF</>}
              </Button>
            )}
          </PDFDownloadLink>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 pt-8 space-y-8">
        {/* Header */}
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-6" data-card>
          <div className="space-y-2">
            <div className="flex items-center space-x-3">
              <h1 className="text-4xl md:text-5xl font-bold font-mono tracking-tight">{report.domain}</h1>
              <Badge variant="outline" className={`uppercase font-bold tracking-widest px-3 py-1 ${getRiskColor(report.riskScore.level)}`}>
                {report.riskScore.level} RISK
              </Badge>
            </div>
            <p className="text-muted-foreground font-mono text-sm flex items-center">
              <Activity className="w-4 h-4 mr-2" />
              Analyzed: {new Date(report.analyzedAt).toLocaleString()}
            </p>
            {report.shodanTags && report.shodanTags.length > 0 && (
              <div className="flex items-center gap-2 flex-wrap">
                <Tag className="w-3 h-3 text-muted-foreground" />
                {report.shodanTags.map((tag, i) => (
                  <Badge key={i} variant="secondary" className="font-mono text-[10px] uppercase tracking-wider bg-primary/10 text-primary border border-primary/30">{tag}</Badge>
                ))}
              </div>
            )}
          </div>
          <div className="flex items-center gap-4 bg-card border border-border p-4 rounded-lg">
            <div className="text-right">
              <div className="text-xs text-muted-foreground font-mono font-bold tracking-wider mb-1">OVERALL SCORE</div>
              <div className="text-3xl font-bold font-mono leading-none">
                <span className={report.riskScore.overall > 80 ? 'text-green-600' : report.riskScore.overall > 60 ? 'text-amber-800' : 'text-red-600'}>
                  {report.riskScore.overall}
                </span>
                <span className="text-muted-foreground text-xl">/100</span>
              </div>
            </div>
            <div className="w-16 h-16 rounded-full border-4 flex items-center justify-center border-muted relative">
              <Shield className="w-6 h-6 text-muted-foreground" />
            </div>
          </div>
        </div>

        <Tabs defaultValue="overview" className="w-full">
          <TabsList className="bg-card border border-border h-12 w-full justify-start overflow-x-auto overflow-y-hidden rounded-none md:rounded-md no-print mb-6">
            <TabsTrigger value="overview"       className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">OVERVIEW</TabsTrigger>
            <TabsTrigger value="infrastructure" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">INFRASTRUCTURE</TabsTrigger>
            <TabsTrigger value="dns"            className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">DNS RECORDS</TabsTrigger>
            <TabsTrigger value="security"       className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">SECURITY CHECKS</TabsTrigger>
            <TabsTrigger value="exposure"       className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">EXPOSURE</TabsTrigger>
          </TabsList>

          {/* ── OVERVIEW ── */}
          <TabsContent value="overview" className="space-y-6 mt-0">

            {/* Visit Site */}
            <div className="flex justify-end">
              <a
                href={`https://${report.domain}`}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 px-4 py-2 rounded border border-primary/40 bg-primary/10 hover:bg-primary/20 text-primary font-mono text-xs tracking-wider transition-colors"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                VISIT SITE
              </a>
            </div>

            {/* Security Radar */}
            <Card className="border-border bg-card/50">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center gap-2">
                  <Shield className="w-4 h-4" />
                  SECURITY POSTURE
                </CardTitle>
              </CardHeader>
              <CardContent>
                <SecurityRadar
                  overall={report.riskScore.overall}
                  level={report.riskScore.level}
                  breakdown={report.riskScore.breakdown}
                />
              </CardContent>
            </Card>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Card className="bg-card border-border/50"><CardContent className="p-6"><Globe className="w-5 h-5 text-primary mb-2" /><div className="text-2xl font-bold font-mono">{report.subdomains.length}</div><div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Subdomains</div></CardContent></Card>
              <Card className="bg-card border-border/50"><CardContent className="p-6"><Database className="w-5 h-5 text-primary mb-2" /><div className="text-2xl font-bold font-mono">{report.dnsRecords.length}</div><div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">DNS Records</div></CardContent></Card>
              <Card className="bg-card border-border/50"><CardContent className="p-6"><Network className="w-5 h-5 text-primary mb-2" /><div className="text-2xl font-bold font-mono">{report.openPorts.length}</div><div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Open Ports</div></CardContent></Card>
              <Card className="bg-card border-border/50"><CardContent className="p-6"><Mail className="w-5 h-5 text-primary mb-2" /><div className="text-2xl font-bold font-mono">{report.emailAddresses.length}</div><div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Exposed Emails</div></CardContent></Card>
            </div>

            {/* Subdomains */}
            <Card className="border-border bg-card/50">
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary">SUBDOMAINS</CardTitle>
                <CardDescription className="font-mono text-xs">Discovered subdomains and IP addresses</CardDescription>
              </CardHeader>
              <CardContent>
                {(() => {
                  const visible    = report.subdomains.filter((s: any) => s.status !== 'inactive');
                  const staleCount = report.subdomains.filter((s: any) => s.status === 'inactive').length;
                  return visible.length > 0 ? (
                    <>
                      <div className="overflow-x-auto rounded-md border border-border">
                        <Table>
                          <TableHeader className="bg-muted/50">
                            <TableRow>
                              <TableHead className="font-mono font-bold">Subdomain</TableHead>
                              <TableHead className="font-mono font-bold">IP Address</TableHead>
                              <TableHead className="font-mono font-bold">Kaynak</TableHead>
                              <TableHead className="font-mono font-bold">Durum</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {visible.map((sub: any, i: number) => {
                              const isNoHttp = sub.status === 'not_found';
                              return (
                                <TableRow key={i} className={isNoHttp ? "hover:bg-amber-50/30 opacity-80" : "hover:bg-muted/30"}>
                                  <TableCell className={`font-mono font-medium ${isNoHttp ? 'text-amber-800/80' : 'text-primary/90'}`}>{sub.name}</TableCell>
                                  <TableCell className="font-mono text-muted-foreground">{sub.ip || '-'}</TableCell>
                                  <TableCell className="font-mono text-xs">
                                    <Badge variant="outline" className="border-border/50 text-muted-foreground">{sub.source}</Badge>
                                  </TableCell>
                                  <TableCell className="font-mono text-xs">
                                    {isNoHttp
                                      ? <Badge variant="outline" className="border-amber-400/60 text-amber-700 bg-amber-50/50">HTTP 404</Badge>
                                      : <Badge variant="outline" className="border-green-400/60 text-green-700 bg-green-50/50">active</Badge>
                                    }
                                  </TableCell>
                                </TableRow>
                              );
                            })}
                          </TableBody>
                        </Table>
                      </div>
                      {staleCount > 0 && (
                        <p className="text-xs font-mono text-muted-foreground/60 mt-2">
                          + {staleCount} stale record(s) hidden (DNS çözümlenemiyor)
                        </p>
                      )}
                    </>
                  ) : (
                    <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">No subdomains found.</div>
                  );
                })()}
              </CardContent>
            </Card>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Host Info */}
              <Card className="border-border bg-card/50">
                <CardHeader><CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center"><Server className="w-4 h-4 mr-2" />HOST INFORMATION</CardTitle></CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50"><span className="text-muted-foreground font-mono text-sm">IP</span><span className="col-span-2 font-mono text-sm">{report.ipAddress || 'Unknown'}</span></div>
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50"><span className="text-muted-foreground font-mono text-sm">Location</span><span className="col-span-2 font-mono text-sm">{report.city ? `${report.city}, ` : ''}{report.country || 'Unknown'}</span></div>
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50"><span className="text-muted-foreground font-mono text-sm">ISP</span><span className="col-span-2 font-mono text-sm">{report.isp || 'Unknown'}</span></div>
                  <div className="grid grid-cols-3 gap-2 py-2"><span className="text-muted-foreground font-mono text-sm">ASN</span><span className="col-span-2 font-mono text-sm">{report.asn} {report.asnOrg ? `(${report.asnOrg})` : ''}</span></div>
                </CardContent>
              </Card>

              {/* Risk Breakdown */}
              <Card className="border-border bg-card/50">
                <CardHeader><CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center"><Activity className="w-4 h-4 mr-2" />RISK BREAKDOWN</CardTitle></CardHeader>
                <CardContent className="space-y-4">
                  {[
                    { label: 'Network Security', val: report.riskScore.breakdown.networkSecurity },
                    { label: 'DNS Security',     val: report.riskScore.breakdown.dnsSecurity },
                    { label: 'Email Security',   val: report.riskScore.breakdown.emailSecurity },
                    { label: 'SSL Security',     val: report.riskScore.breakdown.sslSecurity },
                  ].map(({ label, val }) => (
                    <div key={label}>
                      <div className="flex justify-between font-mono text-xs mb-1"><span>{label}</span><span>{val}/100</span></div>
                      <Progress value={val} className="h-2" />
                    </div>
                  ))}
                </CardContent>
              </Card>
            </div>

            {/* Score Breakdown Table */}
            {report.scoreBreakdown && report.scoreBreakdown.length > 0 && (
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <ListChecks className="w-4 h-4 mr-2" />SCORE BREAKDOWN
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="overflow-x-auto rounded-md border border-border">
                    <Table>
                      <TableHeader className="bg-muted/50">
                        <TableRow>
                          <TableHead className="font-mono font-bold">Category</TableHead>
                          <TableHead className="font-mono font-bold">Check</TableHead>
                          <TableHead className="font-mono font-bold text-right">Points</TableHead>
                          <TableHead className="font-mono font-bold text-center">Status</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {(() => {
                          let lastCat = "";
                          return report.scoreBreakdown!.map((item, i) => {
                            const isNew = item.category !== lastCat;
                            lastCat = item.category;
                            return (
                              <TableRow key={i} className="hover:bg-muted/30">
                                <TableCell className="font-mono text-xs text-muted-foreground">{isNew ? item.category : ""}</TableCell>
                                <TableCell className="font-mono text-sm">{item.item}</TableCell>
                                <TableCell className="font-mono text-right text-sm">
                                  {item.maxPoints > 0
                                    ? <span className={item.points === item.maxPoints ? 'text-green-600' : item.points === 0 ? 'text-red-600' : 'text-amber-800'}>{item.points}/{item.maxPoints}</span>
                                    : <span className="text-muted-foreground">—</span>}
                                </TableCell>
                                <TableCell className="text-center">
                                  {item.status === 'pass'    && <CheckCircle className="w-4 h-4 text-green-600 mx-auto" />}
                                  {item.status === 'fail'    && <XCircle className="w-4 h-4 text-red-600 mx-auto" />}
                                  {item.status === 'partial' && <AlertTriangle className="w-4 h-4 text-amber-700 mx-auto" />}
                                </TableCell>
                              </TableRow>
                            );
                          });
                        })()}
                      </TableBody>
                    </Table>
                  </div>
                </CardContent>
              </Card>
            )}
          </TabsContent>

          {/* ── INFRASTRUCTURE ── */}
          <TabsContent value="infrastructure" className="space-y-6 mt-0">

            {/* Cloud Infrastructure */}
            {report.cloudInfrastructure && report.cloudInfrastructure.length > 0 && (
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <Cloud className="w-4 h-4 mr-2" />CLOUD INFRASTRUCTURE
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">Detected from DNS records and IP ranges</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                    {report.cloudInfrastructure.map((svc, i) => (
                      <div key={i} className="flex items-start gap-3 p-3 border border-border/60 rounded-lg bg-muted/20">
                        <Cloud className="w-4 h-4 text-primary mt-0.5 shrink-0" />
                        <div>
                          <div className="font-mono font-bold text-sm">{svc.provider}</div>
                          <div className="font-mono text-xs text-primary/70">{svc.service}</div>
                          <div className="font-mono text-[10px] text-muted-foreground mt-0.5 truncate">{svc.evidence}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            <Card className="border-border bg-card/50">
              <CardHeader><CardTitle className="text-sm font-mono tracking-widest text-primary">OPEN PORTS</CardTitle></CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                  {report.openPorts.map((port, i) => (
                    <button key={i} onClick={() => setSelectedPort(selectedPort?.port === port.port ? null : port)}
                      className={`text-left p-3 rounded border transition-colors ${selectedPort?.port === port.port ? 'border-primary bg-primary/10' : 'border-border hover:border-primary/50'}`}>
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-mono font-bold text-sm">{port.port}/tcp</span>
                        <span className={`text-[10px] px-2 py-0.5 rounded font-bold uppercase ${port.risk === 'critical' ? 'bg-red-200 text-red-900' : port.risk === 'high' ? 'bg-orange-200 text-orange-900' : port.risk === 'medium' ? 'bg-amber-200 text-amber-950' : 'bg-green-200 text-green-900'}`}>
                          {port.risk}
                        </span>
                      </div>
                      <div className="font-mono text-xs text-muted-foreground">{port.service}</div>
                      {port.version && <div className="font-mono text-xs text-primary/70 mt-1">{port.version}</div>}
                    </button>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Technologies */}
            {report.technologies && report.technologies.length > 0 && (
              <Card className="border-border bg-card/50">
                <CardHeader><CardTitle className="text-sm font-mono tracking-widest text-primary">TECHNOLOGIES</CardTitle></CardHeader>
                <CardContent>
                  <div className="flex flex-wrap gap-2">
                    {report.technologies.map((tech, i) => (
                      <div key={i} className="flex items-center gap-1.5 px-3 py-1.5 rounded border border-border bg-card font-mono text-xs">
                        <span className="text-muted-foreground">{tech.category}:</span>
                        <span className="text-primary font-medium">{tech.name}</span>
                        <span className="text-muted-foreground/60">{tech.confidence}%</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}
          </TabsContent>

          {/* ── DNS RECORDS ── */}
          <TabsContent value="dns" className="space-y-6 mt-0">
            <Card className="border-border bg-card/50">
              <CardHeader><CardTitle className="text-sm font-mono tracking-widest text-primary">DNS RECORDS</CardTitle></CardHeader>
              <CardContent>
                <div className="overflow-x-auto rounded-md border border-border">
                  <Table>
                    <TableHeader className="bg-muted/50">
                      <TableRow>
                        <TableHead className="font-mono font-bold">Type</TableHead>
                        <TableHead className="font-mono font-bold">Value</TableHead>
                        <TableHead className="font-mono font-bold">TTL</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {report.dnsRecords.map((rec, i) => (
                        <TableRow key={i} className="hover:bg-muted/30">
                          <TableCell><Badge variant="outline" className="font-mono text-xs border-primary/30 text-primary">{rec.type}</Badge></TableCell>
                          <TableCell className="font-mono text-sm break-all">{rec.value}</TableCell>
                          <TableCell className="font-mono text-xs text-muted-foreground">{rec.ttl ?? '-'}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* ── SECURITY CHECKS ── */}
          <TabsContent value="security" className="space-y-6 mt-0">
            <div className="space-y-3">
              {report.securityChecks.map((check, i) => (
                <Card key={i} className={`border-border bg-card/50 ${check.status === 'fail' ? 'border-red-300/50' : check.status === 'warning' ? 'border-amber-400/50' : ''}`}>
                  <CardContent className="p-4 flex items-start gap-4">
                    <div className="mt-0.5 shrink-0">{getStatusIcon(check.status)}</div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap mb-1">
                        <span className="font-mono font-bold text-sm">{check.name}</span>
                        <span className={`text-[10px] px-2 py-0.5 rounded font-bold uppercase border ${getRiskColor(check.riskLevel)}`}>{check.riskLevel}</span>
                      </div>
                      <p className="font-mono text-xs text-muted-foreground">{check.description}</p>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>

            {/* SSL Certificate */}
            {report.ssl && (
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center gap-2">
                    <Lock className="w-4 h-4" />SSL/TLS CERTIFICATE
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">Issuer</span>
                    <span className="col-span-2 font-mono text-sm">{report.ssl.issuer}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">Valid From</span>
                    <span className="col-span-2 font-mono text-sm">{new Date(report.ssl.validFrom).toLocaleDateString()}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">Valid To</span>
                    <span className="col-span-2 font-mono text-sm flex items-center gap-2">
                      {new Date(report.ssl.validTo).toLocaleDateString()}
                      {report.ssl.daysRemaining && (
                        <Badge variant="outline" className={`${report.ssl.daysRemaining < 30 ? 'text-destructive border-destructive' : 'text-green-500 border-green-500'}`}>
                          {report.ssl.daysRemaining} days left
                        </Badge>
                      )}
                    </span>
                  </div>
                  {report.ssl.grade && (
                    <div className="grid grid-cols-3 gap-2 py-2">
                      <span className="text-muted-foreground font-mono text-sm">Grade</span>
                      <span className="col-span-2 font-mono font-bold text-lg text-primary">{report.ssl.grade}</span>
                    </div>
                  )}
                </CardContent>
              </Card>
            )}

            {/* Blacklist Results */}
            {report.blacklistResults && report.blacklistResults.length > 0 && (
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4" />IP REPUTATION / BLACKLISTS
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">
                    {report.blacklistResults.filter(b => b.listed).length} listing(s) found across {report.blacklistResults.length} sources
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {report.blacklistResults.map((bl, i) => (
                      <div key={i} className={`flex items-start gap-3 p-3 rounded-lg border ${bl.listed ? 'border-red-400/50 bg-red-50/10' : 'border-border/40 bg-muted/20'}`}>
                        {bl.listed
                          ? <XCircle className="w-4 h-4 text-red-500 shrink-0 mt-0.5" />
                          : <CheckCircle className="w-4 h-4 text-green-600 shrink-0 mt-0.5" />}
                        <div>
                          <div className="font-mono font-bold text-sm">{bl.name}</div>
                          <div className={`font-mono text-xs ${bl.listed ? 'text-red-500 font-semibold' : 'text-muted-foreground'}`}>
                            {bl.listed ? 'LISTED' : 'Clean'}
                          </div>
                          <div className="font-mono text-[10px] text-muted-foreground/70 mt-0.5">{bl.description}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            {/* HTTP Security Headers */}
            {report.httpSecurityHeaders && report.httpSecurityHeaders.length > 0 && (
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <ShieldAlert className="w-4 h-4 mr-2" />HTTP SECURITY HEADERS
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">
                    <span className="text-green-600 font-semibold">{report.httpSecurityHeaders.filter(h => h.present).length} present</span>
                    {' / '}
                    <span className="text-red-600 font-semibold">{report.httpSecurityHeaders.filter(h => !h.present).length} missing</span>
                    {' — OWASP recommended headers'}
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-2">
                    {report.httpSecurityHeaders.map((header, i) => (
                      <div key={i} className={`flex items-start gap-3 p-3 border rounded-lg ${header.present ? 'border-green-300/40 bg-green-50/5' : 'border-red-300/40 bg-red-50/5'}`}>
                        {header.present ? <ShieldCheck className="w-4 h-4 text-green-600 mt-0.5 shrink-0" /> : <ShieldAlert className="w-4 h-4 text-red-500 mt-0.5 shrink-0" />}
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-mono font-bold text-sm">{header.name}</span>
                            <Badge variant="outline" className={`text-[10px] uppercase ${header.severity === 'high' ? 'border-red-400 text-red-700' : header.severity === 'medium' ? 'border-amber-500 text-amber-800' : 'border-gray-300 text-gray-600'}`}>{header.severity}</Badge>
                            {!header.present && <Badge variant="outline" className="text-[10px] border-red-400 text-red-700">MISSING</Badge>}
                          </div>
                          <p className="font-mono text-xs text-muted-foreground mt-0.5">{header.description}</p>
                          {header.present && header.value && (
                            <div className="mt-1 px-2 py-1 bg-muted/40 border border-border/50 rounded font-mono text-[10px] text-foreground/70 break-all">
                              {header.value.length > 100 ? header.value.slice(0, 100) + '…' : header.value}
                            </div>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}
          </TabsContent>

          {/* ── EXPOSURE ── */}
          <TabsContent value="exposure" className="space-y-6 mt-0">

            {/* Phone Numbers */}
            {report.phoneNumbers && report.phoneNumbers.length > 0 && (
              <Card className="border-border bg-card/50">
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <Terminal className="w-4 h-4 mr-2" />PHONE NUMBERS
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">Extracted from website content</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="flex flex-wrap gap-2">
                    {report.phoneNumbers.map((phone, i) => (
                      <div key={i} className="flex items-center gap-2 px-3 py-2 rounded border border-primary/30 bg-primary/5 font-mono text-sm">
                        <span className="text-primary">📞</span>
                        <span className="text-foreground font-medium">{phone}</span>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            <Card className="border-border bg-card/50">
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center"><Mail className="w-4 h-4 mr-2" />EMAIL PATTERNS</CardTitle>
                {report.emailBreaches && report.emailBreaches.some(b => b.checked) && (
                  <CardDescription className="font-mono text-xs">HIBP breach check performed</CardDescription>
                )}
              </CardHeader>
              <CardContent>
                <div className="space-y-2">
                  {report.emailAddresses.map((email, i) => {
                    const breach = report.emailBreaches?.find(b => b.email === email);
                    return (
                      <div key={i} className={`flex items-center justify-between p-2 rounded border font-mono text-xs ${breach?.checked && breach.breachCount > 0 ? 'border-red-300/40 bg-red-50/10' : 'border-border/50 bg-background'}`}>
                        <div className="flex items-center gap-2">
                          <Mail className="w-3 h-3 text-muted-foreground shrink-0" />
                          <span>{email}</span>
                        </div>
                        {breach?.checked ? (
                          breach.breachCount > 0 ? (
                            <div className="flex items-center gap-1 text-red-600">
                              <Flame className="w-3 h-3" />
                              <span className="font-bold">{breach.breachCount} breach{breach.breachCount > 1 ? 'es' : ''}</span>
                            </div>
                          ) : (
                            <div className="flex items-center gap-1 text-green-600">
                              <ShieldCheck className="w-3 h-3" />
                              <span>Clean</span>
                            </div>
                          )
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>

      {/* Port detail sheet */}
      <Sheet open={!!selectedPort} onOpenChange={() => setSelectedPort(null)}>
        <SheetContent className="bg-card border-border">
          <SheetHeader>
            <SheetTitle className="font-mono">PORT {selectedPort?.port}/tcp</SheetTitle>
            <SheetDescription className="font-mono text-xs">{selectedPort?.service}</SheetDescription>
          </SheetHeader>
          {selectedPort && (
            <div className="mt-6 space-y-4 font-mono text-sm">
              {selectedPort.version && <div><span className="text-muted-foreground">Version: </span>{selectedPort.version}</div>}
              {selectedPort.banner && <div><span className="text-muted-foreground block mb-1">Banner:</span><pre className="text-xs bg-background p-3 rounded border border-border overflow-auto max-h-48">{selectedPort.banner}</pre></div>}
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
