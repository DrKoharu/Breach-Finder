import { jsPDF } from 'jspdf';
import { ScanReport } from '../types';

const MARGIN = 14;
const PAGE_WIDTH = 210;
const CONTENT_WIDTH = PAGE_WIDTH - MARGIN * 2;
const LINE_HEIGHT = 5;
const PDF_INK = '#26251e';
const PDF_BODY = '#5a5852';

function truncate(text: string, maxLen: number): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxLen) return normalized;
  return `${normalized.slice(0, maxLen - 3)}...`;
}

function wrapText(doc: jsPDF, text: string, maxWidth: number): string[] {
  return doc.splitTextToSize(text, maxWidth) as string[];
}

function ensureSpace(doc: jsPDF, y: number, needed: number): number {
  const pageHeight = doc.internal.pageSize.getHeight();
  if (y + needed > pageHeight - MARGIN) {
    doc.addPage();
    return MARGIN;
  }
  return y;
}

function sectionTitle(doc: jsPDF, title: string, y: number): number {
  y = ensureSpace(doc, y, LINE_HEIGHT + 4);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(PDF_INK);
  doc.text(title, MARGIN, y);
  return y + LINE_HEIGHT + 2;
}

function bodyText(doc: jsPDF, lines: string[], y: number): number {
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(PDF_BODY);
  for (const line of lines) {
    const wrapped = wrapText(doc, line, CONTENT_WIDTH);
    for (const w of wrapped) {
      y = ensureSpace(doc, y, LINE_HEIGHT);
      doc.text(w, MARGIN, y);
      y += LINE_HEIGHT;
    }
  }
  return y + 2;
}

function hostnameFromUrl(url: string): string {
  try {
    return new URL(url).hostname.replace(/[^a-z0-9.-]/gi, '-') || 'report';
  } catch {
    return 'report';
  }
}

export function exportScanReportToPdf(report: ScanReport, targetUrl: string): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  let y = MARGIN;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.setTextColor(PDF_INK);
  doc.text('Breach Finder — Security Report', MARGIN, y);
  y += 10;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(PDF_BODY);
  doc.text(`Target: ${targetUrl}`, MARGIN, y);
  y += LINE_HEIGHT;
  doc.text(`Exported: ${new Date().toLocaleString()}`, MARGIN, y);
  y += LINE_HEIGHT + 4;

  y = sectionTitle(doc, 'Summary', y);
  y = bodyText(doc, [
    `Security Score: ${report.securityScore} / 100`,
    `Performance Score: ${report.performanceScore} / 100`,
    `Critical & High Issues: ${report.criticalIssuesCount}`,
    `Total Vulnerabilities: ${report.vulnerabilities.length}`,
  ], y);

  if (report.techStack && report.techStack.length > 0) {
    y = sectionTitle(doc, 'Detected Stack', y);
    const stackLines = report.techStack.map((t) => `• ${t.name} (v${t.version})`);
    y = bodyText(doc, stackLines, y);
  }

  if (report.cdnDetection) {
    y = sectionTitle(doc, 'CDN & Cloud', y);
    const status = report.cdnDetection.detected ? 'Active' : 'Not Detected';
    const provider = report.cdnDetection.provider ? ` — ${report.cdnDetection.provider}` : '';
    y = bodyText(doc, [
      `Status: ${status}${provider}`,
      report.cdnDetection.recommendation,
    ], y);
  }

  if (report.trendData.length > 0) {
    y = sectionTitle(doc, '30-Day Security Trend', y);
    const trendLines = report.trendData.map((d) => `${d.date}: ${d.score}`);
    y = bodyText(doc, trendLines, y);
  }

  y = sectionTitle(doc, 'Identified Vulnerabilities', y);

  if (report.vulnerabilities.length === 0) {
    y = bodyText(doc, ['No vulnerabilities found in this scan.'], y);
  } else {
    report.vulnerabilities.forEach((vuln, index) => {
      y = ensureSpace(doc, y, LINE_HEIGHT * 6);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(11);
      doc.setTextColor(PDF_INK);
      const title = `${index + 1}. ${vuln.title} [${vuln.severity}]`;
      const titleWrapped = wrapText(doc, title, CONTENT_WIDTH);
      for (const w of titleWrapped) {
        y = ensureSpace(doc, y, LINE_HEIGHT);
        doc.text(w, MARGIN, y);
        y += LINE_HEIGHT;
      }

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(10);
      doc.setTextColor(PDF_BODY);

      const blocks = [
        `Difficulty: ${vuln.difficulty}`,
        truncate(vuln.description, 400),
        `Impact: ${truncate(vuln.impact, 300)}`,
        `Executive: ${truncate(vuln.recommendations.executive, 350)}`,
        `Technical: ${truncate(vuln.recommendations.technical, 350)}`,
      ];

      if (vuln.endpoints && vuln.endpoints.length > 0) {
        blocks.push(`Endpoints: ${vuln.endpoints.slice(0, 5).join(', ')}`);
      }

      y = bodyText(doc, blocks, y);
      y += 2;
    });
  }

  const filename = `breach-finder-report-${hostnameFromUrl(targetUrl)}.pdf`;
  doc.save(filename);
}
