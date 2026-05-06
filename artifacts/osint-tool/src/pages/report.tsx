import { useEffect, useState, useRef } from "react";
import { useRoute, useLocation } from "wouter";
import { 
  Shield, AlertTriangle, CheckCircle, XCircle, Download, 
  Globe, Server, Database, Lock, Mail, Activity, 
  ChevronRight, Network, ArrowLeft, Cpu, Bug, Tag,
  ExternalLink, Terminal, AlertOctagon, Info, Loader2,
  Cloud, Camera, ListChecks, ShieldAlert, ShieldCheck, Flame
} from "lucide-react";
import { PDFDownloadLink } from "@react-pdf/renderer";
import { ReportPDF } from "@/components/ReportPDF";
import { SecurityRadar } from "@/components/SecurityRadar";
import { 
  useAnalyzeDomain,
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
import { Skeleton } from "@/components/ui/skeleton";

const SCAN_STEPS = [
  "Initializing analysis engine...",
  "Querying crt.sh for subdomains...",
  "Resolving DNS records (A/AAAA/CNAME/MX/NS)...",
  "Checking autonomous system information...",
  "Analyzing SSL certificate chain...",
  "Querying Shodan for open ports & banners...",
  "Checking CVE vulnerability database...",
  "Fingerprinting technologies via HTTP...",
  "Scanning HTTP security headers...",
  "Detecting cloud infrastructure from DNS...",
  "Checking emails in breach database (HIBP)...",
  "Calculating risk score...",
  "Generating final report..."
];

export default function Report() {
  const [, params] = useRoute("/report/:domain");
  const [, setLocation] = useLocation();
  const domain = params?.domain ? decodeURIComponent(params.domain) : "";
  const email = new URLSearchParams(window.location.search).get("email") ?? undefined;
  
  const [report, setReport] = useState<DomainReport | null>(null);
  const [scanStep, setScanStep] = useState(0);
  const [selectedPort, setSelectedPort] = useState<DomainReportOpenPortsItem | null>(null);
  const [selectedCve, setSelectedCve] = useState<string | null>(null);
  const analyzeDomain = useAnalyzeDomain();
  
  const hasFired = useRef(false);

  useEffect(() => {
    if (!domain) {
      setLocation("/");
      return;
    }

    if (!hasFired.current) {
      hasFired.current = true;
      analyzeDomain.mutate({ data: { domain, email: email ?? null } }, {
        onSuccess: (data) => {
          setReport(data);
        },
        onError: (err) => {
          console.error("Analysis failed:", err);
          // In a real app we might want to show an error state
        }
      });
    }
  }, [domain, analyzeDomain, setLocation]);

  // Simulate scanning progress steps
  useEffect(() => {
    if (analyzeDomain.isPending) {
      const interval = setInterval(() => {
        setScanStep((prev) => {
          if (prev < SCAN_STEPS.length - 1) return prev + 1;
          return prev;
        });
      }, 1500);
      return () => clearInterval(interval);
    }
    return undefined;
  }, [analyzeDomain.isPending]);

  const handlePrint = () => {
    window.print();
  };

  const pdfFilename = report ? `osint-${report.domain}-${new Date(report.analyzedAt).toISOString().slice(0, 10)}.pdf` : "osint-report.pdf";

  if (analyzeDomain.isError) {
    const errMsg = (analyzeDomain.error as any)?.data?.message ?? "Analysis failed. Please check the domain and try again.";
    return (
      <div className="min-h-screen bg-background flex items-center justify-center">
        <div className="text-center space-y-4 max-w-sm">
          <AlertTriangle className="w-10 h-10 text-amber-700 mx-auto" />
          <p className="font-mono font-bold text-primary">ANALYSIS FAILED</p>
          <p className="font-mono text-sm text-muted-foreground">{errMsg}</p>
          <Button variant="outline" onClick={() => setLocation("/")} className="font-mono">
            <ArrowLeft className="w-4 h-4 mr-2" />
            BACK
          </Button>
        </div>
      </div>
    );
  }

  if (analyzeDomain.isPending || !report) {
    return (
      <div className="min-h-screen bg-background flex flex-col items-center justify-center p-6">
        <div className="w-full max-w-xl space-y-8">
          <div className="text-center space-y-4">
            <div className="inline-flex p-4 rounded-full bg-primary/10 mb-4">
              <Activity className="w-12 h-12 text-primary" />
            </div>
            <h2 className="text-2xl font-bold font-mono">
              ANALYZING {domain.toUpperCase()}
            </h2>
            <p className="text-muted-foreground font-mono">
              {SCAN_STEPS[scanStep]}
            </p>
          </div>
          
          <div className="space-y-2">
            <div className="flex justify-between text-xs font-mono text-muted-foreground">
              <span>PROGRESS</span>
              <span>{Math.round(((scanStep + 1) / SCAN_STEPS.length) * 100)}%</span>
            </div>
            <Progress 
              value={((scanStep + 1) / SCAN_STEPS.length) * 100} 
              className="h-2 bg-primary/20"
              // Add a custom class if needed to style the indicator
            />
          </div>
          
          <div className="bg-card border border-border p-4 rounded-md font-mono text-xs text-muted-foreground overflow-hidden">
            <div className="opacity-50">] Target acquired: {domain}</div>
            {Array.from({ length: scanStep + 1 }).map((_, i) => (
              <div key={i}>
                ] {SCAN_STEPS[i]} {i < scanStep ? "[DONE]" : "[IN_PROGRESS]"}
              </div>
            ))}
            <div>_</div>
          </div>
        </div>
      </div>
    );
  }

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
      case 'pass': return <CheckCircle className="w-5 h-5 text-green-600" />;
      case 'fail': return <XCircle className="w-5 h-5 text-red-600" />;
      case 'warning': return <AlertTriangle className="w-5 h-5 text-amber-700" />;
      default: return <Shield className="w-5 h-5 text-muted-foreground" />;
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground pb-20 print-ready">
      {/* Top Nav (No print) */}
      <div className="border-b border-border bg-card/50 backdrop-blur sticky top-0 z-50 no-print">
        <div className="max-w-7xl mx-auto px-4 h-14 flex items-center justify-between">
          <Button variant="ghost" size="sm" onClick={() => setLocation('/')} className="font-mono text-muted-foreground hover:text-primary">
            <ArrowLeft className="w-4 h-4 mr-2" />
            NEW SCAN
          </Button>
          <div className="font-mono font-bold text-sm tracking-widest text-primary/80">
            OSINT // DOMAIN REPORT
          </div>
          <PDFDownloadLink
            document={<ReportPDF report={report} />}
            fileName={pdfFilename}
            className="inline-flex"
          >
            {({ loading }) => (
              <Button
                variant="outline"
                size="sm"
                disabled={loading}
                className="font-mono border-primary/30 hover:bg-primary/10 hover:text-primary disabled:opacity-50"
              >
                {loading ? (
                  <><Loader2 className="w-4 h-4 mr-2 animate-spin" />BUILDING…</>
                ) : (
                  <><Download className="w-4 h-4 mr-2" />EXPORT PDF</>
                )}
              </Button>
            )}
          </PDFDownloadLink>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 pt-8 space-y-8">
        {/* Header Section */}
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-6" data-card>
          <div className="space-y-2">
            <div className="flex items-center space-x-3">
              <h1 className="text-4xl md:text-5xl font-bold font-mono tracking-tight">
                {report.domain}
              </h1>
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
                  <Badge key={i} variant="secondary" className="font-mono text-[10px] uppercase tracking-wider bg-primary/10 text-primary border border-primary/30">
                    {tag}
                  </Badge>
                ))}
              </div>
            )}
          </div>
          
          <div className="flex items-center gap-4 bg-card border border-border p-4 rounded-lg">
            <div className="text-right">
              <div className="text-xs text-muted-foreground font-mono font-bold tracking-wider mb-1">OVERALL SCORE</div>
              <div className="text-3xl font-bold font-mono leading-none">
                <span className={
                  report.riskScore.overall > 80 ? 'text-green-600' :
                  report.riskScore.overall > 60 ? 'text-amber-800' : 'text-red-600'
                }>{report.riskScore.overall}</span>
                <span className="text-muted-foreground text-xl">/100</span>
              </div>
            </div>
            <div className="w-16 h-16 rounded-full border-4 flex items-center justify-center border-muted relative">
               {/* Just a simple visual indicator */}
               <div className="absolute inset-0 rounded-full border-4 border-transparent border-t-primary animate-spin" style={{ animationDuration: '3s' }}></div>
               <Shield className="w-6 h-6 text-muted-foreground" />
            </div>
          </div>
        </div>

        {/* Print-only title */}
        <div className="hidden print:block text-2xl font-bold mb-4 border-b pb-2">
          OSINT Domain Analysis Report
        </div>

        <Tabs defaultValue="overview" className="w-full">
          <TabsList className="bg-card border border-border h-12 w-full justify-start overflow-x-auto overflow-y-hidden rounded-none md:rounded-md no-print mb-6">
            <TabsTrigger value="overview" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">OVERVIEW</TabsTrigger>
            <TabsTrigger value="infrastructure" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">INFRASTRUCTURE</TabsTrigger>
            <TabsTrigger value="dns" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">DNS RECORDS</TabsTrigger>
            <TabsTrigger value="security" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">SECURITY CHECKS</TabsTrigger>
            <TabsTrigger value="exposure" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">EXPOSURE</TabsTrigger>
            <TabsTrigger value="graph" className="font-mono text-xs tracking-wider data-[state=active]:bg-primary/20 data-[state=active]:text-primary">NETWORK GRAPH</TabsTrigger>
          </TabsList>

          <TabsContent value="overview" className="space-y-6 mt-0 print:block print:opacity-100">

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
            <Card className="border-border bg-card/50" data-card>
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

            {/* Quick Stats Grid */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              <Card className="bg-card border-border/50" data-card>
                <CardContent className="p-6">
                  <Globe className="w-5 h-5 text-primary mb-2" />
                  <div className="text-2xl font-bold font-mono">{report.subdomains.length}</div>
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Subdomains</div>
                </CardContent>
              </Card>
              <Card className="bg-card border-border/50" data-card>
                <CardContent className="p-6">
                  <Database className="w-5 h-5 text-primary mb-2" />
                  <div className="text-2xl font-bold font-mono">{report.dnsRecords.length}</div>
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">DNS Records</div>
                </CardContent>
              </Card>
              <Card className="bg-card border-border/50" data-card>
                <CardContent className="p-6">
                  <Network className="w-5 h-5 text-primary mb-2" />
                  <div className="text-2xl font-bold font-mono">{report.openPorts.length}</div>
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Open Ports</div>
                </CardContent>
              </Card>
              <Card className="bg-card border-border/50" data-card>
                <CardContent className="p-6">
                  <Mail className="w-5 h-5 text-primary mb-2" />
                  <div className="text-2xl font-bold font-mono">{report.emailAddresses.length}</div>
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Exposed Emails</div>
                </CardContent>
              </Card>
              {report.vulns && report.vulns.length > 0 && (
                <Card className="bg-destructive/10 border-destructive/30" data-card>
                  <CardContent className="p-6">
                    <Bug className="w-5 h-5 text-destructive mb-2" />
                    <div className="text-2xl font-bold font-mono text-destructive">{report.vulns.length}</div>
                    <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">CVEs Found</div>
                  </CardContent>
                </Card>
              )}
            </div>

            {/* Subdomains — shown directly on overview */}
            <Card className="border-border bg-card/50" data-card>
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
                    <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                      No subdomains found.
                    </div>
                  );
                })()}
              </CardContent>
            </Card>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              {/* Host Info */}
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <Server className="w-4 h-4 mr-2" />
                    HOST INFORMATION
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">IP Address</span>
                    <span className="col-span-2 font-mono text-sm">{report.ipAddress || 'Unknown'}</span>
                  </div>
                  {report.os && (
                    <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                      <span className="text-muted-foreground font-mono text-sm flex items-center gap-1"><Cpu className="w-3 h-3" />OS</span>
                      <span className="col-span-2 font-mono text-sm text-primary">{report.os}</span>
                    </div>
                  )}
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">Location</span>
                    <span className="col-span-2 font-mono text-sm">{report.city ? `${report.city}, ` : ''}{report.country || 'Unknown'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">ISP</span>
                    <span className="col-span-2 font-mono text-sm">{report.isp || 'Unknown'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 py-2 border-b border-border/50">
                    <span className="text-muted-foreground font-mono text-sm">ASN</span>
                    <span className="col-span-2 font-mono text-sm">{report.asn} {report.asnOrg ? `(${report.asnOrg})` : ''}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 py-2">
                    <span className="text-muted-foreground font-mono text-sm">Hosting</span>
                    <span className="col-span-2 font-mono text-sm">{report.hostingType || 'Unknown'}</span>
                  </div>
                </CardContent>
              </Card>

              {/* Risk Breakdown */}
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <Activity className="w-4 h-4 mr-2" />
                    RISK BREAKDOWN
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div>
                    <div className="flex justify-between font-mono text-xs mb-1">
                      <span>Network Security</span>
                      <span>{report.riskScore.breakdown.networkSecurity}/100</span>
                    </div>
                    <Progress value={report.riskScore.breakdown.networkSecurity} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between font-mono text-xs mb-1">
                      <span>DNS Security</span>
                      <span>{report.riskScore.breakdown.dnsSecurity}/100</span>
                    </div>
                    <Progress value={report.riskScore.breakdown.dnsSecurity} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between font-mono text-xs mb-1">
                      <span>Email Security</span>
                      <span>{report.riskScore.breakdown.emailSecurity}/100</span>
                    </div>
                    <Progress value={report.riskScore.breakdown.emailSecurity} className="h-2" />
                  </div>
                  <div>
                    <div className="flex justify-between font-mono text-xs mb-1">
                      <span>SSL Security</span>
                      <span>{report.riskScore.breakdown.sslSecurity}/100</span>
                    </div>
                    <Progress value={report.riskScore.breakdown.sslSecurity} className="h-2" />
                  </div>
                </CardContent>
              </Card>
            </div>

            {/* Score Breakdown Table */}
            {report.scoreBreakdown && report.scoreBreakdown.length > 0 && (
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <ListChecks className="w-4 h-4 mr-2" />
                    SCORE BREAKDOWN
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">Detailed contribution of each security factor to the overall score</CardDescription>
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
                          let lastCategory = "";
                          return report.scoreBreakdown!.map((item, i) => {
                            const isNewCategory = item.category !== lastCategory;
                            lastCategory = item.category;
                            return (
                              <TableRow key={i} className="hover:bg-muted/30">
                                <TableCell className="font-mono text-xs text-muted-foreground">
                                  {isNewCategory ? item.category : ""}
                                </TableCell>
                                <TableCell className="font-mono text-sm">{item.item}</TableCell>
                                <TableCell className="font-mono text-right text-sm">
                                  {item.maxPoints > 0 ? (
                                    <span className={item.points === item.maxPoints ? 'text-green-600' : item.points === 0 ? 'text-red-600' : 'text-amber-800'}>
                                      {item.points}/{item.maxPoints}
                                    </span>
                                  ) : (
                                    <span className="text-muted-foreground">—</span>
                                  )}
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

          <TabsContent value="infrastructure" className="space-y-6 mt-0 print:block print:opacity-100">

            {/* Cloud Infrastructure */}
            {report.cloudInfrastructure && report.cloudInfrastructure.length > 0 && (
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <Cloud className="w-4 h-4 mr-2" />
                    CLOUD INFRASTRUCTURE
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">Cloud providers and services detected from DNS records and IP ranges</CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                    {report.cloudInfrastructure.map((svc, i) => (
                      <div key={i} className="flex items-start gap-3 p-3 border border-border/60 rounded-lg bg-muted/20 hover:border-primary/30 transition-colors">
                        <div className="w-8 h-8 rounded flex items-center justify-center bg-primary/10 shrink-0">
                          <Cloud className="w-4 h-4 text-primary" />
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="font-mono font-bold text-sm text-foreground">{svc.provider}</div>
                          <div className="font-mono text-xs text-primary/70">{svc.service}</div>
                          <div className="font-mono text-[10px] text-muted-foreground truncate mt-0.5">{svc.evidence}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            )}

            <Card className="border-border bg-card/50" data-card>
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary">SUBDOMAINS</CardTitle>
                <CardDescription className="font-mono text-xs">Discovered subdomains and their resolved IPs</CardDescription>
              </CardHeader>
              <CardContent>
                {report.subdomains.length > 0 ? (
                  <div className="overflow-x-auto rounded-md border border-border">
                    <Table>
                      <TableHeader className="bg-muted/50">
                        <TableRow>
                          <TableHead className="font-mono font-bold">Subdomain</TableHead>
                          <TableHead className="font-mono font-bold">IP Address</TableHead>
                          <TableHead className="font-mono font-bold">Source</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {report.subdomains.map((sub, i) => (
                          <TableRow key={i} className={`hover:bg-muted/30 ${(sub as any).status === 'inactive' ? 'opacity-60' : ''}`}>
                            <TableCell className="font-mono font-medium text-primary/90">
                              <div className="flex items-center gap-2">
                                {sub.name}
                                {(sub as any).status === 'inactive' && (
                                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-gray-200 text-gray-600 border border-gray-300">stale</span>
                                )}
                              </div>
                            </TableCell>
                            <TableCell className="font-mono text-muted-foreground">{sub.ip || <span className="text-xs text-muted-foreground/60 italic">DNS çözümlenmedi</span>}</TableCell>
                            <TableCell className="font-mono text-xs">
                              <Badge variant="outline" className="border-border/50 text-muted-foreground">{sub.source}</Badge>
                            </TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </div>
                ) : (
                  <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                    No subdomains discovered.
                  </div>
                )}
              </CardContent>
            </Card>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary">TECHNOLOGIES</CardTitle>
                </CardHeader>
                <CardContent>
                   {report.technologies.length > 0 ? (
                     <div className="space-y-4">
                       {Array.from(new Set(report.technologies.map(t => t.category))).map(category => (
                         <div key={category} className="space-y-2">
                           <h4 className="font-mono text-xs text-muted-foreground uppercase tracking-wider">{category}</h4>
                           <div className="flex flex-wrap gap-2">
                             {report.technologies.filter(t => t.category === category).map((t, i) => (
                               <Badge key={i} variant="secondary" className="font-mono bg-secondary/50 border border-secondary text-secondary-foreground hover:bg-secondary">
                                 {t.name} {t.version && <span className="opacity-50 ml-1">v{t.version}</span>}
                               </Badge>
                             ))}
                           </div>
                         </div>
                       ))}
                     </div>
                   ) : (
                    <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                      No technologies fingerprinted.
                    </div>
                   )}
                </CardContent>
              </Card>

              {report.ssl && (
                <Card className="border-border bg-card/50" data-card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono tracking-widest text-primary">SSL/TLS CERTIFICATE</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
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
                      <span className="col-span-2 font-mono text-sm flex items-center">
                        {new Date(report.ssl.validTo).toLocaleDateString()}
                        {report.ssl.daysRemaining && (
                          <Badge variant="outline" className={`ml-2 ${report.ssl.daysRemaining < 30 ? 'text-destructive border-destructive' : 'text-green-500 border-green-500'}`}>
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
            </div>
          </TabsContent>

          <TabsContent value="dns" className="space-y-6 mt-0 print:block print:opacity-100">
             <Card className="border-border bg-card/50" data-card>
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary">DNS RECORDS</CardTitle>
                <CardDescription className="font-mono text-xs">Complete DNS resolution mapping</CardDescription>
              </CardHeader>
              <CardContent>
                {report.dnsRecords.length > 0 ? (
                  <div className="space-y-6">
                    {Array.from(new Set(report.dnsRecords.map(r => r.type))).sort().map(type => {
                      const records = report.dnsRecords.filter(r => r.type === type);
                      return (
                        <div key={type} className="space-y-2">
                          <h4 className="font-mono font-bold text-sm tracking-wider flex items-center">
                            <span className="w-12 inline-block text-primary">{type}</span>
                            <span className="text-muted-foreground text-xs font-normal">({records.length} records)</span>
                          </h4>
                          <div className="border border-border/50 rounded-md overflow-hidden">
                            {records.map((r, i) => (
                              <div key={i} className={`p-3 font-mono text-sm ${i !== records.length - 1 ? 'border-b border-border/50' : ''} bg-muted/20 break-all`}>
                                {r.value}
                                {r.ttl && <span className="ml-4 text-xs text-muted-foreground">TTL: {r.ttl}</span>}
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                ) : (
                  <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                    No DNS records found.
                  </div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

          <TabsContent value="security" className="space-y-6 mt-0 print:block print:opacity-100">
            <Card className="border-border bg-card/50" data-card>
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary">SECURITY POSTURE CHECKS</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {report.securityChecks.map((check, i) => (
                    <div key={i} className="flex p-4 border border-border/50 rounded-lg bg-card hover:border-primary/30 transition-colors">
                      <div className="mr-4 mt-0.5">
                        {getStatusIcon(check.status)}
                      </div>
                      <div className="flex-1 space-y-1">
                        <div className="flex justify-between items-start">
                          <h4 className="font-mono font-bold text-sm">{check.name}</h4>
                          <Badge variant="outline" className={`text-[10px] uppercase ${getRiskColor(check.riskLevel)}`}>
                            {check.riskLevel}
                          </Badge>
                        </div>
                        <p className="text-xs font-mono text-muted-foreground leading-relaxed">
                          {check.description}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Blacklist Results */}
            {report.blacklistResults && report.blacklistResults.length > 0 && (
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4" />IP REPUTATION / BLACKLISTS
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">
                    DNS-based blacklist check — {report.blacklistResults.filter(b => b.listed).length} listing(s) found across {report.blacklistResults.length} sources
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
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                    <ShieldAlert className="w-4 h-4 mr-2" />
                    HTTP SECURITY HEADERS
                  </CardTitle>
                  <CardDescription className="font-mono text-xs">
                    Response headers checked against OWASP best practices
                    {' — '}
                    <span className="text-green-600 font-semibold">{report.httpSecurityHeaders.filter(h => h.present).length} present</span>
                    {', '}
                    <span className="text-red-600 font-semibold">{report.httpSecurityHeaders.filter(h => !h.present).length} missing</span>
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {report.httpSecurityHeaders.map((header, i) => (
                      <div
                        key={i}
                        className={`flex items-start gap-4 p-4 border rounded-lg transition-colors ${
                          header.present
                            ? 'border-green-300/40 bg-green-50/5 hover:border-green-400/60'
                            : 'border-red-300/40 bg-red-50/5 hover:border-red-400/60'
                        }`}
                      >
                        <div className="shrink-0 mt-0.5">
                          {header.present
                            ? <ShieldCheck className="w-5 h-5 text-green-600" />
                            : <ShieldAlert className="w-5 h-5 text-red-500" />
                          }
                        </div>
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap mb-1">
                            <span className="font-mono font-bold text-sm">{header.name}</span>
                            <Badge variant="outline" className={`text-[10px] uppercase ${
                              header.severity === 'high' ? 'border-red-400 text-red-700 bg-red-50' :
                              header.severity === 'medium' ? 'border-amber-500 text-amber-800 bg-amber-50' :
                              'border-gray-300 text-gray-600'
                            }`}>
                              {header.severity}
                            </Badge>
                            {!header.present && (
                              <Badge variant="outline" className="text-[10px] uppercase border-red-400 text-red-700 bg-red-50">MISSING</Badge>
                            )}
                          </div>
                          <p className="font-mono text-xs text-muted-foreground">{header.description}</p>
                          {header.present && header.value && (
                            <div className="mt-2 px-2 py-1 bg-muted/40 border border-border/50 rounded font-mono text-[10px] text-foreground/70 break-all">
                              {header.value.length > 120 ? header.value.slice(0, 120) + '…' : header.value}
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

          <TabsContent value="exposure" className="space-y-6 mt-0 print:block print:opacity-100">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <Card className="border-border bg-card/50" data-card>
                <CardHeader>
                  <CardTitle className="text-sm font-mono tracking-widest text-primary">OPEN PORTS</CardTitle>
                </CardHeader>
                <CardContent>
                  {report.openPorts.length > 0 ? (
                    <div className="overflow-x-auto rounded-md border border-border">
                      <Table>
                        <TableHeader className="bg-muted/50">
                          <TableRow>
                            <TableHead className="font-mono font-bold w-20">Port</TableHead>
                            <TableHead className="font-mono font-bold">Service</TableHead>
                            <TableHead className="font-mono font-bold">Product / Banner</TableHead>
                            <TableHead className="font-mono font-bold text-right">Risk</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {report.openPorts.map((port, i) => (
                            <TableRow
                              key={i}
                              className="hover:bg-muted/30 cursor-pointer"
                              onClick={() => setSelectedPort(port)}
                            >
                              <TableCell className="font-mono font-medium">{port.port}</TableCell>
                              <TableCell className="font-mono text-muted-foreground uppercase">{port.service}</TableCell>
                              <TableCell className="font-mono text-xs text-muted-foreground max-w-[200px]">
                                {port.product ? (
                                  <span className="text-foreground/80">
                                    {port.product}{port.version ? ` ${port.version}` : ''}
                                  </span>
                                ) : port.banner ? (
                                  <span className="truncate block" title={port.banner}>{port.banner.slice(0, 60)}{port.banner.length > 60 ? '…' : ''}</span>
                                ) : (
                                  <span className="opacity-40">—</span>
                                )}
                              </TableCell>
                              <TableCell className="text-right">
                                <Badge variant="outline" className={`uppercase text-[10px] ${getRiskColor(port.risk)}`}>
                                  {port.risk}
                                </Badge>
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </div>
                  ) : (
                    <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                      No open ports detected via Shodan.
                    </div>
                  )}
                </CardContent>
              </Card>

              <div className="space-y-6">
                <Card className="border-border bg-card/50" data-card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                      <Mail className="w-4 h-4 mr-2" />
                      EXPOSED EMAILS
                    </CardTitle>
                    {report.emailBreaches && report.emailBreaches.some(b => b.checked) && (
                      <CardDescription className="font-mono text-xs">
                        HIBP breach check performed — addresses found in known data breaches are flagged
                      </CardDescription>
                    )}
                  </CardHeader>
                  <CardContent>
                    {report.emailAddresses.length > 0 ? (
                      <div className="space-y-2">
                        {report.emailAddresses.map((email, i) => {
                          const breach = report.emailBreaches?.find(b => b.email === email);
                          return (
                            <div key={i} className={`flex items-center justify-between px-3 py-2 border rounded font-mono text-sm transition-colors ${
                              breach?.checked && breach.breachCount > 0
                                ? 'bg-red-50/10 border-red-300/40 hover:border-red-400/60'
                                : 'bg-muted border-border hover:border-primary/30'
                            }`}>
                              <span>{email}</span>
                              <div className="flex items-center gap-2 ml-3 shrink-0">
                                {breach?.checked ? (
                                  breach.breachCount > 0 ? (
                                    <div className="flex items-center gap-1.5" title={`Found in ${breach.breachCount} breach(es): ${breach.breachNames?.join(', ')}`}>
                                      <Flame className="w-3.5 h-3.5 text-red-500" />
                                      <span className="text-[11px] font-bold text-red-600">{breach.breachCount} breach{breach.breachCount > 1 ? 'es' : ''}</span>
                                    </div>
                                  ) : (
                                    <div className="flex items-center gap-1" title="Not found in any known breaches">
                                      <ShieldCheck className="w-3.5 h-3.5 text-green-600" />
                                      <span className="text-[11px] text-green-600">Clean</span>
                                    </div>
                                  )
                                ) : breach && !breach.checked ? (
                                  <span className="text-[10px] text-muted-foreground">HIBP N/A</span>
                                ) : null}
                              </div>
                            </div>
                          );
                        })}
                        {report.emailBreaches && !report.emailBreaches.some(b => b.checked) && (
                          <p className="text-xs font-mono text-muted-foreground mt-2">
                            HIBP_API_KEY not configured — breach data unavailable
                          </p>
                        )}
                      </div>
                    ) : (
                      <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                        No exposed emails found in public sources.
                      </div>
                    )}
                  </CardContent>
                </Card>

                <Card className="border-border bg-card/50" data-card>
                  <CardHeader>
                    <CardTitle className="text-sm font-mono tracking-widest text-primary">SHARED HOSTING</CardTitle>
                  </CardHeader>
                  <CardContent>
                    {report.sharedHosting.length > 0 ? (
                      <div className="space-y-2">
                        <p className="text-xs text-muted-foreground font-mono mb-4">Other domains hosted on the same infrastructure:</p>
                        <div className="flex flex-wrap gap-2">
                          {report.sharedHosting.map((domain, i) => (
                            <Badge key={i} variant="outline" className="font-mono border-border/50 hover:border-primary/50 transition-colors">
                              {domain}
                            </Badge>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <div className="p-8 text-center border border-dashed border-border rounded font-mono text-sm text-muted-foreground">
                        No co-hosted domains detected.
                      </div>
                    )}
                  </CardContent>
                </Card>

                {report.phoneNumbers && report.phoneNumbers.length > 0 && (
                  <Card className="border-border bg-card/50" data-card>
                    <CardHeader>
                      <CardTitle className="text-sm font-mono tracking-widest text-primary flex items-center">
                        <Terminal className="w-4 h-4 mr-2" />PHONE NUMBERS
                      </CardTitle>
                      <CardDescription className="font-mono text-xs">Extracted from website content</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="flex flex-wrap gap-2">
                        {report.phoneNumbers.map((phone, i) => (
                          <Badge key={i} variant="outline" className="font-mono border-primary/30 text-primary/80 text-xs px-3 py-1">
                            {phone}
                          </Badge>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}

                {report.vulns && report.vulns.length > 0 && (
                  <Card className="border-destructive/40 bg-destructive/5" data-card>
                    <CardHeader>
                      <CardTitle className="text-sm font-mono tracking-widest text-destructive flex items-center">
                        <Bug className="w-4 h-4 mr-2" />
                        CVE VULNERABILITIES
                      </CardTitle>
                      <CardDescription className="font-mono text-xs text-muted-foreground">
                        Known vulnerabilities detected by Shodan on this host
                      </CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="space-y-2">
                        {report.vulns.map((cve, i) => (
                          <button
                            key={i}
                            onClick={() => setSelectedCve(cve)}
                            className="w-full flex items-center justify-between p-3 border border-destructive/30 rounded bg-destructive/5 hover:bg-destructive/10 transition-colors group text-left"
                          >
                            <div className="flex items-center gap-2">
                              <AlertOctagon className="w-4 h-4 text-destructive shrink-0" />
                              <span className="font-mono text-sm font-bold text-destructive">{cve}</span>
                            </div>
                            <span className="text-xs font-mono text-muted-foreground group-hover:text-foreground transition-colors">View details →</span>
                          </button>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}
              </div>
            </div>
          </TabsContent>

          <TabsContent value="graph" className="space-y-6 mt-0 print:block print:opacity-100">
             <Card className="border-border bg-card/50 min-h-[500px] flex flex-col" data-card>
              <CardHeader>
                <CardTitle className="text-sm font-mono tracking-widest text-primary">NETWORK GRAPH</CardTitle>
                <CardDescription className="font-mono text-xs">DNS and Infrastructure topology</CardDescription>
              </CardHeader>
              <CardContent className="flex-1 p-0 relative overflow-hidden rounded-b-lg border-t border-border" style={{backgroundColor: 'hsl(330 50% 10%)', minHeight: 500}}>
                {/* SVG Graph rendering */}
                {report.graphNodes.length > 0 ? (
                   <GraphVisualizer nodes={report.graphNodes} edges={report.graphEdges} />
                ) : (
                  <div className="flex items-center justify-center h-full min-h-[500px] font-mono text-sm" style={{color: 'hsl(330 30% 55%)'}}>Insufficient data to build network graph</div>
                )}
              </CardContent>
            </Card>
          </TabsContent>

        </Tabs>
      </div>

      {/* Port Detail Sheet */}
      <Sheet open={!!selectedPort} onOpenChange={(open) => { if (!open) setSelectedPort(null); }}>
        <SheetContent side="right" className="w-full sm:max-w-lg bg-card border-border overflow-y-auto">
          <SheetHeader className="mb-6">
            <SheetTitle className="font-mono text-primary flex items-center gap-2">
              <Terminal className="w-5 h-5" />
              PORT {selectedPort?.port} — {selectedPort?.service?.toUpperCase()}
            </SheetTitle>
            <SheetDescription className="font-mono text-xs">
              Shodan banner grab result
            </SheetDescription>
          </SheetHeader>

          {selectedPort && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 gap-4">
                <div className="p-4 rounded-md border border-border bg-background/50 space-y-1">
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Port</div>
                  <div className="text-2xl font-bold font-mono text-primary">{selectedPort.port}</div>
                </div>
                <div className="p-4 rounded-md border border-border bg-background/50 space-y-1">
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider">Risk</div>
                  <Badge variant="outline" className={`uppercase font-bold text-sm px-3 py-1 mt-1 ${getRiskColor(selectedPort.risk)}`}>
                    {selectedPort.risk}
                  </Badge>
                </div>
              </div>

              {(selectedPort.product || selectedPort.version) && (
                <div className="space-y-2">
                  <h4 className="text-xs font-mono uppercase tracking-widest text-muted-foreground">Software</h4>
                  <div className="p-3 rounded border border-border bg-background/50 font-mono text-sm">
                    <span className="text-foreground font-semibold">{selectedPort.product}</span>
                    {selectedPort.version && <span className="text-muted-foreground ml-2">v{selectedPort.version}</span>}
                  </div>
                </div>
              )}

              {selectedPort.banner ? (
                <div className="space-y-2">
                  <h4 className="text-xs font-mono uppercase tracking-widest text-muted-foreground">Raw Banner</h4>
                  <pre className="p-4 rounded border border-border bg-black/60 text-green-400 font-mono text-xs overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                    {selectedPort.banner}
                  </pre>
                </div>
              ) : (
                <div className="p-6 border border-dashed border-border rounded text-center font-mono text-sm text-muted-foreground">
                  No banner captured for this port.
                </div>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* CVE Detail Sheet */}
      <CveDetailSheet cveId={selectedCve} onClose={() => setSelectedCve(null)} />
    </div>
  );
}

// Simple force-directed graph-like visualizer using SVG
function GraphVisualizer({ nodes, edges }: { nodes: any[], edges: any[] }) {
  // Simple deterministic layout algorithm
  // Center is domain. Subdomains orbit. IPs orbit subdomains.
  
  const width = 800;
  const height = 500;
  const cx = width / 2;
  const cy = height / 2;
  
  // Basic categorization
  const domainNode = nodes.find(n => n.type === 'domain');
  const subdomainNodes = nodes.filter(n => n.type === 'subdomain');
  const ipNodes = nodes.filter(n => n.type === 'ip');
  const otherNodes = nodes.filter(n => n.type !== 'domain' && n.type !== 'subdomain' && n.type !== 'ip');
  
  const layoutNodes = new Map();
  
  if (domainNode) {
    layoutNodes.set(domainNode.id, { ...domainNode, x: cx, y: cy });
  }
  
  // Orbit 1: Subdomains
  const r1 = 150;
  subdomainNodes.forEach((node, i) => {
    const angle = (i / Math.max(1, subdomainNodes.length)) * Math.PI * 2;
    layoutNodes.set(node.id, { 
      ...node, 
      x: cx + Math.cos(angle) * r1, 
      y: cy + Math.sin(angle) * r1 
    });
  });
  
  // Orbit 2: IPs & Others
  const r2 = 250;
  const outerNodes = [...ipNodes, ...otherNodes];
  outerNodes.forEach((node, i) => {
    // If it has a connection, try to place it near its parent, else distribute
    const relatedEdge = edges.find(e => e.target === node.id || e.source === node.id);
    let angle = (i / Math.max(1, outerNodes.length)) * Math.PI * 2;
    
    if (relatedEdge) {
      const parentId = relatedEdge.source === node.id ? relatedEdge.target : relatedEdge.source;
      const parent = layoutNodes.get(parentId);
      if (parent) {
        // Place near parent
        const parentAngle = Math.atan2(parent.y - cy, parent.x - cx);
        angle = parentAngle + (Math.random() - 0.5) * 0.5; // slight spread
      }
    }
    
    layoutNodes.set(node.id, { 
      ...node, 
      x: cx + Math.cos(angle) * r2, 
      y: cy + Math.sin(angle) * r2 
    });
  });

  // Fixed colors that work on the dark graph background
  const NODE_COLORS: Record<string, string> = {
    domain:    '#e060a0',
    subdomain: '#c04080',
    ip:        '#a78bfa',
    mx:        '#f472b6',
    ns:        '#c084fc',
    default:   '#94a3b8',
  };
  const getNodeColor = (type: string) => NODE_COLORS[type] ?? NODE_COLORS.default;

  const layoutNodesArray = Array.from(layoutNodes.values());

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width="100%"
      height="500"
      preserveAspectRatio="xMidYMid meet"
      style={{display:'block'}}
    >
      {/* Edges */}
      {edges.map((edge, i) => {
        const source = layoutNodes.get(edge.source);
        const target = layoutNodes.get(edge.target);
        if (!source || !target) return null;
        return (
          <g key={i}>
            <line
              x1={source.x} y1={source.y}
              x2={target.x} y2={target.y}
              stroke="#4a1a30"
              strokeWidth="1.5"
              opacity="0.8"
            />
            {edge.label && (
              <text
                x={(source.x + target.x) / 2}
                y={(source.y + target.y) / 2 - 5}
                fill="#805060"
                fontSize="10"
                fontFamily="monospace"
                textAnchor="middle"
              >
                {edge.label}
              </text>
            )}
          </g>
        );
      })}

      {/* Nodes */}
      {layoutNodesArray.map((node, i) => {
        const color = getNodeColor(node.type);
        const r = node.type === 'domain' ? 24 : node.type === 'subdomain' ? 16 : 12;
        return (
          <g key={i} style={{cursor:'pointer', opacity:1}}>
            {/* Glow */}
            <circle cx={node.x} cy={node.y} r={r + 6} fill={color} opacity="0.15" />
            {/* Circle */}
            <circle
              cx={node.x} cy={node.y}
              r={r}
              fill="#1a0814"
              stroke={color}
              strokeWidth="2.5"
            />
            {/* Label */}
            <text
              x={node.x}
              y={node.y + r + 14}
              fill="#f0c0d8"
              fontSize="10"
              fontFamily="monospace"
              textAnchor="middle"
            >
              {node.label}
            </text>
            {/* Type badge dot for domain */}
            {node.type === 'domain' && (
              <circle cx={node.x} cy={node.y} r={6} fill={color} opacity="0.9" />
            )}
          </g>
        );
      })}
    </svg>
  );
}

function CveDetailSheet({ cveId, onClose }: { cveId: string | null; onClose: () => void }) {
  const { data, isLoading, isError } = useGetCveDetail(cveId ?? "", {
    query: { enabled: !!cveId, queryKey: getGetCveDetailQueryKey(cveId ?? "") },
  });

  const getSeverityColor = (severity?: string) => {
    switch (severity?.toUpperCase()) {
      case "CRITICAL": return "text-red-900 bg-red-200 border-red-400";
      case "HIGH":     return "text-orange-900 bg-orange-200 border-orange-400";
      case "MEDIUM":   return "text-amber-950 bg-amber-200 border-amber-500";
      case "LOW":      return "text-green-900 bg-green-200 border-green-400";
      default:         return "text-gray-700 bg-gray-200 border-gray-400";
    }
  };

  const getCvssBarColor = (score?: number) => {
    if (!score) return "bg-gray-300";
    if (score >= 9) return "bg-red-500";
    if (score >= 7) return "bg-orange-500";
    if (score >= 4) return "bg-amber-500";
    return "bg-green-500";
  };

  return (
    <Sheet open={!!cveId} onOpenChange={(open) => { if (!open) onClose(); }}>
      <SheetContent side="right" className="w-full sm:max-w-lg bg-card border-border overflow-y-auto">
        <SheetHeader className="mb-6">
          <SheetTitle className="font-mono text-destructive flex items-center gap-2">
            <Bug className="w-5 h-5" />
            {cveId}
          </SheetTitle>
          <SheetDescription className="font-mono text-xs">
            Live data from NIST National Vulnerability Database
          </SheetDescription>
        </SheetHeader>

        {isLoading && (
          <div className="space-y-4">
            <Skeleton className="h-20 w-full rounded-md" />
            <Skeleton className="h-32 w-full rounded-md" />
            <Skeleton className="h-16 w-full rounded-md" />
            <Skeleton className="h-16 w-full rounded-md" />
          </div>
        )}

        {isError && (
          <div className="p-6 border border-dashed border-destructive/30 rounded text-center space-y-2">
            <AlertOctagon className="w-8 h-8 text-destructive mx-auto" />
            <p className="font-mono text-sm text-muted-foreground">Failed to load CVE details from NVD.</p>
            <a
              href={`https://nvd.nist.gov/vuln/detail/${cveId}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-mono text-primary hover:underline"
            >
              View on NVD directly <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        )}

        {data && (
          <div className="space-y-6">
            {/* CVSS Score */}
            {data.cvssScore !== undefined && (
              <div className="p-4 rounded-md border border-border bg-background/50 space-y-3">
                <div className="flex items-center justify-between">
                  <div>
                    <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider mb-1">
                      CVSS {data.cvssVersion} Score
                    </div>
                    <div className="text-4xl font-bold font-mono">
                      <span className={data.cvssScore >= 9 ? 'text-destructive' : data.cvssScore >= 7 ? 'text-orange-500' : data.cvssScore >= 4 ? 'text-amber-700' : 'text-green-500'}>
                        {data.cvssScore.toFixed(1)}
                      </span>
                      <span className="text-muted-foreground text-xl">/10</span>
                    </div>
                  </div>
                  {data.severity && (
                    <Badge variant="outline" className={`uppercase font-bold text-sm px-4 py-2 ${getSeverityColor(data.severity)}`}>
                      {data.severity}
                    </Badge>
                  )}
                </div>
                <div className="w-full h-2 rounded-full bg-muted overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all ${getCvssBarColor(data.cvssScore)}`}
                    style={{ width: `${(data.cvssScore / 10) * 100}%` }}
                  />
                </div>
              </div>
            )}

            {/* Description */}
            <div className="space-y-2">
              <h4 className="text-xs font-mono uppercase tracking-widest text-muted-foreground flex items-center gap-1">
                <Info className="w-3 h-3" /> Description
              </h4>
              <p className="text-sm font-mono text-foreground/80 leading-relaxed p-3 bg-background/50 border border-border rounded">
                {data.description}
              </p>
            </div>

            {/* Dates */}
            <div className="grid grid-cols-2 gap-3">
              {data.publishedDate && (
                <div className="p-3 rounded border border-border bg-background/50">
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider mb-1">Published</div>
                  <div className="font-mono text-sm">{new Date(data.publishedDate).toLocaleDateString()}</div>
                </div>
              )}
              {data.lastModifiedDate && (
                <div className="p-3 rounded border border-border bg-background/50">
                  <div className="text-xs text-muted-foreground font-mono uppercase tracking-wider mb-1">Last Modified</div>
                  <div className="font-mono text-sm">{new Date(data.lastModifiedDate).toLocaleDateString()}</div>
                </div>
              )}
            </div>

            {/* References */}
            {data.references && data.references.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-mono uppercase tracking-widest text-muted-foreground">References</h4>
                <div className="space-y-1">
                  {data.references.map((ref, i) => (
                    <a
                      key={i}
                      href={ref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="flex items-center gap-2 p-2 rounded border border-border/50 bg-background/30 hover:bg-muted/30 transition-colors group text-xs font-mono text-muted-foreground hover:text-foreground truncate"
                    >
                      <ExternalLink className="w-3 h-3 shrink-0 group-hover:text-primary transition-colors" />
                      <span className="truncate">{ref}</span>
                    </a>
                  ))}
                </div>
              </div>
            )}

            {/* NVD link */}
            <a
              href={`https://nvd.nist.gov/vuln/detail/${cveId}`}
              target="_blank"
              rel="noopener noreferrer"
              className="flex items-center justify-center gap-2 w-full p-3 rounded border border-primary/30 bg-primary/5 hover:bg-primary/10 transition-colors font-mono text-sm text-primary"
            >
              <ExternalLink className="w-4 h-4" />
              View full entry on NVD
            </a>
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}
