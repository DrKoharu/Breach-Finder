export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';
export type Difficulty = 'Easy' | 'Medium' | 'Hard';

export interface Recommendations {
  executive: string;
  technical: string;
  code: string;
}

export interface Vulnerability {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  impact: string;
  difficulty: Difficulty;
  recommendations: Recommendations;
  endpoints?: string[]; // Added for aggregated vulnerabilities
}

export interface TechStackItem {
  name: string;
  version: string;
}

export interface ScanReport {
  securityScore: number;
  performanceScore: number;
  criticalIssuesCount: number; // Now represents Critical + High
  vulnerabilities: Vulnerability[];
  trendData: { date: string; score: number }[];
  techStack?: TechStackItem[]; // Added for technology stack detection
  cdnDetection?: { detected: boolean; provider?: string; recommendation: string };
}

export type ScanStage = 'idle' | 'thinking' | 'grepping' | 'reading' | 'editing' | 'done';
