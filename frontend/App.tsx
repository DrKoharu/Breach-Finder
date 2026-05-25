import React, { useState, useEffect, useCallback, useRef } from 'react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { Shield, Activity, AlertOctagon, Search, ArrowRight, Lock, Server, Cloud, CloudOff, History, ChevronDown, Settings, Trash2, Moon, Sun, FileDown } from 'lucide-react';
import { ScanReport, ScanStage } from './types';
import { initialMockReport } from './mockData';
import { analyzeWebsite } from './services/aiService';
import { TimelinePill } from './components/TimelinePill';
import ModelSettings from './components/ModelSettings';
import LegalConsentModal from './components/LegalConsentModal';
import EulaModal from './components/EulaModal';
import { VulnerabilityCard } from './components/VulnerabilityCard';
import { exportScanReportToPdf } from './utils/exportReportPdf';

const THEME_STORAGE_KEY = 'breachFinderTheme';

function getChartColors() {
  const style = getComputedStyle(document.documentElement);
  const rgb = (name: string) => {
    const v = style.getPropertyValue(name).trim();
    if (!v) return '#807d72';
    const parts = v.split(/\s+/).map(Number);
    return `rgb(${parts.join(', ')})`;
  };
  return {
    grid: rgb('--color-chart-grid'),
    tick: rgb('--color-chart-tick'),
    line: rgb('--color-chart-line'),
    tooltipBg: rgb('--color-chart-tooltip-bg'),
    tooltipBorder: rgb('--color-chart-tooltip-border'),
    activeDotStroke: rgb('--color-chart-active-dot-stroke'),
  };
}

export default function App() {
  const [url, setUrl] = useState('');
  const [scannedUrl, setScannedUrl] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [hasScanned, setHasScanned] = useState(false);
  const [scanStage, setScanStage] = useState<ScanStage>('idle');
  const [showSettings, setShowSettings] = useState(false);
  const [showLegalModal, setShowLegalModal] = useState(true);
  const [showEulaModal, setShowEulaModal] = useState(false);
  const [hasAuthorizationConsent, setHasAuthorizationConsent] = useState(false);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [subdomains, setSubdomains] = useState<string[]>([]);
  const [isFetchingSubdomains, setIsFetchingSubdomains] = useState(false);
  
  // History state
  const [scanHistory, setScanHistory] = useState<string[]>([]);
  const [showHistory, setShowHistory] = useState(false);
  const [isDark, setIsDark] = useState(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
    } catch {
      return false;
    }
  });
  const [chartColors, setChartColors] = useState(getChartColors);
  const historyDropdownRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
      localStorage.setItem(THEME_STORAGE_KEY, 'dark');
    } else {
      root.classList.remove('dark');
      localStorage.setItem(THEME_STORAGE_KEY, 'light');
    }
    setChartColors(getChartColors());
  }, [isDark]);

  const toggleTheme = () => setIsDark((prev) => !prev);

  const handleExportPdf = () => {
    if (!report || !scannedUrl) return;
    exportScanReportToPdf(report, scannedUrl);
  };

  // Initialize with mock data on mount and load history
  useEffect(() => {
    setReport(initialMockReport);
    const savedHistory = localStorage.getItem('breachFinderHistory');
    if (savedHistory) {
      try {
        setScanHistory(JSON.parse(savedHistory));
      } catch (e) {
        console.error("Failed to parse history", e);
      }
    }

    // Click outside to close history dropdown
    const handleClickOutside = (event: MouseEvent) => {
      if (historyDropdownRef.current && !historyDropdownRef.current.contains(event.target as Node)) {
        setShowHistory(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleScan = useCallback(async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url || !hasAuthorizationConsent) return;

    setIsScanning(true);
    setScanStage('thinking');
    setScannedUrl(url);
    setHasScanned(true);
    setSubdomains([]);
    setIsFetchingSubdomains(true);

    // Fetch subdomains in parallel without awaiting it to block the main scan
    fetch(`http://localhost:5000/api/subdomains?domain=${encodeURIComponent(url)}`)
      .then(res => res.json())
      .then(data => {
        if (data.success && data.subdomains) {
          setSubdomains(data.subdomains);
        }
      })
      .catch(err => console.error("Failed to fetch subdomains:", err))
      .finally(() => setIsFetchingSubdomains(false));

    // Simulate AI processing stages for visual feedback
    const stages: ScanStage[] = ['grepping', 'reading', 'editing'];
    let currentStageIndex = 0;
    
    const stageInterval = setInterval(() => {
      if (currentStageIndex < stages.length) {
        setScanStage(stages[currentStageIndex]);
        currentStageIndex++;
      } else {
        clearInterval(stageInterval);
      }
    }, 800);

    try {
      const newReport = await analyzeWebsite(url, hasAuthorizationConsent);
      clearInterval(stageInterval);
      setScanStage('done');
      setReport(newReport);
      
      // Update history
      setScanHistory(prev => {
        const newHistory = [url, ...prev.filter(u => u !== url)].slice(0, 10); // Keep last 10
        localStorage.setItem('breachFinderHistory', JSON.stringify(newHistory));
        return newHistory;
      });

    } catch (error) {
      console.error("Scan failed", error);
      setScanStage('idle');
    } finally {
      setTimeout(() => {
        setIsScanning(false);
        setScanStage('idle');
      }, 1500);
    }
  }, [hasAuthorizationConsent, url]);

  const handleUrlChange = (nextUrl: string) => {
    setUrl(nextUrl);
    setHasAuthorizationConsent(false);
  };

  const handleClearHistory = () => {
    setScanHistory([]);
    localStorage.removeItem('breachFinderHistory');
  };

  const getScoreColor = (score: number) => {
    if (score >= 90) return 'text-semantic-success';
    if (score >= 70) return 'text-timeline-done';
    return 'text-semantic-error';
  };

  return (
    <div className="min-h-screen bg-canvas font-sans text-ink selection:bg-primary/20">
      {/* Top Navigation */}
      <header className="h-16 bg-canvas border-b border-hairline flex items-center justify-between px-6 sticky top-0 z-10">
        <div className="flex items-center gap-2">
          <div className="bg-ink text-canvas p-1.5 rounded-md">
            <Lock size={20} />
          </div>
          <span className="font-semibold text-lg tracking-tight">Breach Finder</span>
        </div>
        <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-body">
          <a href="#" className="hover:text-ink transition-colors">Dashboard</a>
          
          <button
            onClick={toggleTheme}
            className="hover:text-ink transition-colors flex items-center gap-1"
            title={isDark ? 'Light mode' : 'Dark mode'}
            aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
          >
            {isDark ? <Sun size={20} /> : <Moon size={20} />}
          </button>
          <button onClick={() => setShowSettings(true)} className="hover:text-ink transition-colors flex items-center gap-1">
            <Settings size={20} />
          </button>
          {/* History Dropdown */}
          <div className="relative" ref={historyDropdownRef}>
            <button 
              onClick={() => setShowHistory(!showHistory)}
              className="hover:text-ink transition-colors flex items-center gap-1"
            >
              History <ChevronDown size={14} className={`transition-transform ${showHistory ? 'rotate-180' : ''}`} />
            </button>
            
            {showHistory && (
              <div className="absolute top-full mt-4 right-0 w-72 bg-surface-card border border-hairline rounded-lg shadow-sm py-2 z-50">
                <div className="px-4 py-2 text-xs font-semibold text-muted uppercase tracking-wider border-b border-hairline-soft mb-2 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <History size={14} /> Scan History
                  </div>
                  {scanHistory.length > 0 && (
                    <button 
                      onClick={handleClearHistory}
                      className="text-semantic-error hover:text-red-500 transition-colors p-1"
                      title="Clear History"
                    >
                      <Trash2 size={14} />
                    </button>
                  )}
                </div>
                {scanHistory.length === 0 ? (
                  <div className="px-4 py-3 text-sm text-muted italic">No previous scans found.</div>
                ) : (
                  <div className="max-h-64 overflow-y-auto">
                    {scanHistory.map((historyUrl, idx) => (
                      <button 
                        key={idx}
                        onClick={() => { 
                          handleUrlChange(historyUrl); 
                          setShowHistory(false); 
                        }}
                        className="w-full text-left px-4 py-2.5 text-sm text-ink hover:bg-canvas-soft transition-colors truncate border-l-2 border-transparent hover:border-primary"
                        title={historyUrl}
                      >
                        {historyUrl}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </nav>
      </header>

      <main className="max-w-[1200px] mx-auto px-6 py-12">
        {/* Hero / Input Section */}
        <section className="mb-16 text-center max-w-2xl mx-auto">
          <h1 className="text-[36px] md:text-[48px] leading-[1.1] tracking-tighter-mega font-normal mb-4">
            Analyze your security posture.
          </h1>
          <p className="text-body text-lg mb-8">
            Enter a URL to identify vulnerabilities, performance bottlenecks, and get actionable remediation steps powered by AI.
          </p>
          
          <form onSubmit={handleScan} className="flex flex-col sm:flex-row gap-3 justify-center">
            <div className="relative w-full sm:w-96">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                <Search size={18} className="text-muted" />
              </div>
              <input
                type="url"
                placeholder="https://example.com"
                className="w-full bg-surface-card border border-hairline text-ink rounded-md pl-10 pr-4 py-2.5 h-11 focus:outline-none focus:border-hairline-strong focus:ring-1 focus:ring-hairline-strong transition-all"
                value={url}
                onChange={(e) => handleUrlChange(e.target.value)}
                required
                disabled={isScanning}
              />
            </div>
            <button
              type="submit"
              disabled={isScanning || !url || !hasAuthorizationConsent}
              className="bg-primary hover:bg-primary-active text-on-primary h-11 px-6 rounded-md font-medium text-sm flex items-center justify-center gap-2 transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {isScanning ? 'Analyzing...' : 'Scan Now'}
              {!isScanning && <ArrowRight size={16} />}
            </button>
          </form>

          {!hasAuthorizationConsent && (
            <button
              type="button"
              onClick={() => setShowLegalModal(true)}
              className="mt-3 text-sm font-medium text-primary hover:text-primary-active transition-colors"
            >
              Review legal consent
            </button>
          )}

          {/* AI Timeline Indicator */}
          {isScanning && (
            <div className="mt-8 flex items-center justify-center gap-2">
              <TimelinePill stage="thinking" activeStage={scanStage} />
              <div className="w-4 h-[1px] bg-hairline"></div>
              <TimelinePill stage="grepping" activeStage={scanStage} />
              <div className="w-4 h-[1px] bg-hairline"></div>
              <TimelinePill stage="reading" activeStage={scanStage} />
              <div className="w-4 h-[1px] bg-hairline"></div>
              <TimelinePill stage="editing" activeStage={scanStage} />
              <div className="w-4 h-[1px] bg-hairline"></div>
              <TimelinePill stage="done" activeStage={scanStage} />
            </div>
          )}
        </section>

        {/* Dashboard Content */}
        {hasScanned && report && (
          <div className={`transition-opacity duration-500 ${isScanning ? 'opacity-40 pointer-events-none' : 'opacity-100'}`}>
            
            {/* Context Text */}
            <div className="mb-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
              <h2 className="text-lg font-medium text-body">
                Web Analisis Preview: <span className="text-ink font-semibold">{scannedUrl}</span>
              </h2>
              <button
                type="button"
                onClick={handleExportPdf}
                disabled={isScanning}
                className="flex items-center justify-center gap-2 bg-surface-card border border-hairline hover:border-hairline-strong text-ink h-10 px-4 rounded-md text-sm font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed shrink-0"
              >
                <FileDown size={16} />
                Export PDF
              </button>
            </div>

            {/* Score Cards */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-12">
              <div className="bg-surface-card border border-hairline rounded-xl p-6 flex flex-col">
                <div className="flex items-center gap-2 text-muted mb-4">
                  <Shield size={18} />
                  <h3 className="text-sm font-semibold uppercase tracking-wider">Security Score</h3>
                </div>
                <div className="flex items-baseline gap-2 mt-auto">
                  <span className={`text-5xl font-light tracking-tighter-lg ${getScoreColor(report.securityScore)}`}>
                    {report.securityScore}
                  </span>
                  <span className="text-muted-soft text-lg">/100</span>
                </div>
              </div>

              <div className="bg-surface-card border border-hairline rounded-xl p-6 flex flex-col">
                <div className="flex items-center gap-2 text-muted mb-4">
                  <Activity size={18} />
                  <h3 className="text-sm font-semibold uppercase tracking-wider">Performance</h3>
                </div>
                <div className="flex items-baseline gap-2 mt-auto">
                  <span className={`text-5xl font-light tracking-tighter-lg ${getScoreColor(report.performanceScore)}`}>
                    {report.performanceScore}
                  </span>
                  <span className="text-muted-soft text-lg">/100</span>
                </div>
              </div>

              <div className="bg-surface-card border border-hairline rounded-xl p-6 flex flex-col">
                <div className="flex items-center gap-2 text-muted mb-4">
                  <AlertOctagon size={18} />
                  <h3 className="text-sm font-semibold uppercase tracking-wider">Critical & High Issues</h3>
                </div>
                <div className="flex items-baseline gap-2 mt-auto">
                  <span className="text-5xl font-light tracking-tighter-lg text-semantic-error">
                    {report.criticalIssuesCount}
                  </span>
                  <span className="text-muted-soft text-lg">found</span>
                </div>
              </div>
            </div>

            {/* Tech Stack & Trend Chart Row */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-12">
              {/* Tech Stack & CDN Panel */}
              <div className="lg:col-span-1 flex flex-col gap-6">
                <div className="bg-surface-card border border-hairline rounded-xl p-6 flex-1">
                  <div className="flex items-center gap-2 text-ink mb-6">
                    <Server size={20} />
                    <h3 className="text-lg font-semibold tracking-tight">Detected Stack</h3>
                  </div>
                  {report.techStack && report.techStack.length > 0 ? (
                    <div className="space-y-3">
                      {report.techStack.map((tech, idx) => (
                        <div key={idx} className="flex items-center justify-between p-3 bg-canvas-soft rounded-lg border border-hairline-soft">
                          <span className="font-medium text-sm text-ink">{tech.name}</span>
                          <span className="font-mono text-xs text-muted bg-surface-strong px-2 py-0.5 rounded">v{tech.version}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-center py-8 text-muted text-sm">
                      No technology stack information detected.
                    </div>
                  )}
                </div>

                {/* Subdomains Panel */}
                <div className="bg-surface-card border border-hairline rounded-xl p-6">
                  <div className="flex items-center justify-between mb-4">
                    <div className="flex items-center gap-2 text-ink">
                      <Search size={18} />
                      <h3 className="text-lg font-semibold tracking-tight">Discovered Subdomains</h3>
                    </div>
                    {subdomains.length > 0 && (
                      <span className="bg-primary/10 text-primary px-2.5 py-0.5 rounded-full text-xs font-semibold">
                        {subdomains.length} found
                      </span>
                    )}
                  </div>
                  
                  {isFetchingSubdomains ? (
                    <div className="flex items-center justify-center py-6 text-muted text-sm">
                      <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-primary mr-2"></div>
                      Searching crt.sh...
                    </div>
                  ) : subdomains.length > 0 ? (
                    <div className="max-h-48 overflow-y-auto space-y-2 pr-2 custom-scrollbar">
                      {subdomains.map((sub, idx) => (
                        <div key={idx} className="flex items-center gap-2 p-2.5 bg-canvas-soft rounded-md border border-hairline-soft">
                          <span className="w-1.5 h-1.5 rounded-full bg-timeline-done shrink-0"></span>
                          <span className="text-sm font-mono text-ink truncate" title={sub}>{sub}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-center py-6 text-muted text-sm bg-canvas-soft rounded-lg border border-hairline-soft">
                      No subdomains discovered.
                    </div>
                  )}
                </div>

                {/* CDN Detection Panel */}
                {report.cdnDetection && (
                  <div className="bg-surface-card border border-hairline rounded-xl p-6">
                    <div className="flex items-center gap-2 text-ink mb-4">
                      {report.cdnDetection.detected ? <Cloud size={20} className="text-timeline-done" /> : <CloudOff size={20} className="text-muted" />}
                      <h3 className="text-lg font-semibold tracking-tight">CDN & Cloud</h3>
                    </div>
                    <div className="bg-canvas-soft rounded-lg border border-hairline-soft p-4">
                      <div className="flex items-center gap-2 mb-2">
                        <span className={`px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wider ${report.cdnDetection.detected ? 'bg-timeline-done/10 text-timeline-done' : 'bg-surface-strong text-muted'}`}>
                          {report.cdnDetection.detected ? 'Active' : 'Not Detected'}
                        </span>
                        {report.cdnDetection.provider && (
                          <span className="text-sm font-medium text-ink">{report.cdnDetection.provider}</span>
                        )}
                      </div>
                      <p className="text-sm text-body leading-relaxed">
                        {report.cdnDetection.recommendation}
                      </p>
                    </div>
                  </div>
                )}
              </div>

              {/* Trend Chart */}
              <div className="lg:col-span-2 bg-surface-card border border-hairline rounded-xl p-6">
                <h3 className="text-lg font-semibold tracking-tight mb-6">30-Day Security Trend</h3>
                <div className="h-[300px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={report.trendData} margin={{ top: 5, right: 20, bottom: 5, left: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke={chartColors.grid} />
                      <XAxis 
                        dataKey="date" 
                        axisLine={false} 
                        tickLine={false} 
                        tick={{ fill: chartColors.tick, fontSize: 12 }} 
                        dy={10}
                      />
                      <YAxis 
                        axisLine={false} 
                        tickLine={false} 
                        tick={{ fill: chartColors.tick, fontSize: 12 }}
                        domain={[0, 100]}
                      />
                      <Tooltip 
                        contentStyle={{ backgroundColor: chartColors.tooltipBg, borderRadius: '8px', border: `1px solid ${chartColors.tooltipBorder}`, boxShadow: 'none' }}
                        itemStyle={{ color: chartColors.line, fontWeight: 500 }}
                      />
                      <Line 
                        type="monotone" 
                        dataKey="score" 
                        stroke={chartColors.line} 
                        strokeWidth={2} 
                        dot={{ fill: chartColors.line, strokeWidth: 2, r: 4 }} 
                        activeDot={{ r: 6, fill: '#f54e00', stroke: chartColors.activeDotStroke }}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>

            {/* Vulnerabilities List */}
            <div>
              <div className="flex items-center justify-between mb-6">
                <h2 className="text-[26px] tracking-tighter-md font-normal">Identified Vulnerabilities</h2>
                <span className="bg-surface-strong text-ink px-3 py-1 rounded-full text-xs font-semibold uppercase tracking-wider">
                  {report.vulnerabilities.length} Issues
                </span>
              </div>
              
              <div className="space-y-4">
                {report.vulnerabilities.map((vuln) => (
                  <VulnerabilityCard key={vuln.id} vuln={vuln} />
                ))}
                {report.vulnerabilities.length === 0 && (
                  <div className="text-center py-12 bg-surface-card border border-hairline rounded-xl">
                    <Shield size={48} className="mx-auto text-muted-soft mb-4" />
                    <h3 className="text-lg font-medium text-ink">No vulnerabilities found</h3>
                    <p className="text-body mt-2">Your security posture looks great based on the current scan.</p>
                  </div>
                )}
              </div>
            </div>

          </div>
        )}
      </main>

      {/* Footer */}
      <footer className="bg-canvas border-t border-hairline py-16 px-12 mt-24">
        <div className="max-w-[1200px] mx-auto flex flex-col md:flex-row items-center justify-between gap-8">
          <div>
            <div className="flex items-center gap-2 mb-4">
              <Lock size={20} className="text-ink" />
              <span className="font-semibold text-lg tracking-tight text-ink">Breach Finder</span>
            </div>
            <p className="text-body text-sm max-w-xs mb-4">
              Professional web security and performance analysis platform powered by AI.
            </p>
            <a
              href="https://github.com/DrKoharu"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 bg-surface-card border border-hairline hover:border-hairline-strong text-ink px-4 py-2 rounded-md text-sm font-medium transition-colors"
              aria-label="GitHub profile DrKoharu"
            >
              <svg viewBox="0 0 24 24" width={18} height={18} fill="currentColor" aria-hidden="true">
                <path d="M12 0C5.37 0 0 5.37 0 12c0 5.3 3.44 9.8 8.21 11.39.6.11.79-.26.79-.58v-2.23c-3.34.73-4.03-1.42-4.03-1.42-.55-1.39-1.33-1.76-1.33-1.76-1.09-.75.08-.73.08-.73 1.2.08 1.84 1.24 1.84 1.24 1.07 1.83 2.81 1.3 3.49 1 .11-.78.42-1.31.76-1.6-2.66-.3-5.47-1.33-5.47-5.31 0-1.31.47-2.38 1.24-3.22-.12-.3-.53-1.52.12-3.18 0 0 1.01-.32 3.3 1.23.96-.27 1.98-.4 3-.4s2.04.13 3 .4c2.29-1.55 3.3-1.23 3.3-1.23.65 1.65.24 2.88.12 3.18.77.84 1.23 1.91 1.23 3.22 0 4.61-2.81 5.62-5.48 5.92.43.37.82 1.1.82 2.22v3.29c0 .32.19.69.8.58C20.56 21.8 24 17.3 24 12 24 5.37 18.63 0 12 0z" />
              </svg>
              DrKoharu
            </a>
          </div>
          <div className="text-sm text-muted text-center md:text-right">
            &copy; {new Date().getFullYear()} Breach Finder. All rights reserved.
          </div>
        </div>
      </footer>
    {showSettings && <ModelSettings onClose={() => setShowSettings(false)} />}
    {showLegalModal && (
      <LegalConsentModal
        consent={hasAuthorizationConsent}
        onConsentChange={setHasAuthorizationConsent}
        onAccept={() => setShowLegalModal(false)}
        onOpenEula={() => setShowEulaModal(true)}
      />
    )}
    {showEulaModal && <EulaModal onClose={() => setShowEulaModal(false)} />}
      </div>
  );
}
