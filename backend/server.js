
/**
 * @license
 * Copyright 2025 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */
import 'dotenv/config';
import express from 'express';
import { GoogleAuth } from 'google-auth-library';
import fetch from 'node-fetch';
import rateLimit from 'express-rate-limit';
import { WebSocketServer, WebSocket } from 'ws';
import dns from 'dns/promises';
import tls from 'tls';
import net from 'net';
import fs from 'fs';
import path from 'path';

// Initialize JSON Database
const dbFile = path.resolve('./scans_history.json');
if (!fs.existsSync(dbFile)) {
  fs.writeFileSync(dbFile, JSON.stringify([]));
}

function getHistory() {
  try {
    const data = fs.readFileSync(dbFile, 'utf8');
    return JSON.parse(data);
  } catch (e) {
    return [];
  }
}

function saveHistory(newScan) {
  const history = getHistory();
  history.push({
    ...newScan,
    timestamp: new Date().toISOString()
  });
  fs.writeFileSync(dbFile, JSON.stringify(history, null, 2));
}

const app = express();
app.use(express.json({limit: process?.env?.API_PAYLOAD_MAX_SIZE || "7mb"}));

const PORT = process?.env?.API_BACKEND_PORT || 5000;
const API_BACKEND_HOST = process?.env?.API_BACKEND_HOST || "127.0.0.1";

const GOOGLE_CLOUD_LOCATION = process?.env?.GOOGLE_CLOUD_LOCATION;
const GOOGLE_CLOUD_PROJECT = process?.env?.GOOGLE_CLOUD_PROJECT;
if (!GOOGLE_CLOUD_PROJECT || !GOOGLE_CLOUD_LOCATION) {
  console.error("Error: Environment variables GOOGLE_CLOUD_PROJECT and GOOGLE_CLOUD_LOCATION must be set.");
  process.exit(1);
}
const PROXY_HEADER = process?.env?.PROXY_HEADER;
if (!PROXY_HEADER) {
  console.error("Error: Environment variables PROXY_HEADER must be set.");
  process.exit(1);
}

app.set('trust proxy', 1 /* number of proxies between user and server */);

// IMPORTANT: Vertex AI Studio Rate Limiting
// This rate limiting configuration protects your backend APIs from abuse.
// Removing it exposes your service to DoS attacks and unexpected costs.
const proxyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // Set ratelimit window at 15min (in ms)
    max: 100, // Limit each IP to 100 requests per window 
    standardHeaders: true, // Return rate limit info in the "RateLimit-*" headers
    legacyHeaders: false, // no "X-RateLimit-*" headers
    message: {
      error: 'Too many requests',
      message: 'You have exceed the request limit, please try again later.'
    },
});
// Apply the rate limiter to the /api-proxy route before the main proxy logic
app.use('/api-proxy', proxyLimiter);

const API_CLIENT_MAP = [
 {
    name: "VertexGenAi:generateContent",
    patternForProxy: "https://aiplatform.googleapis.com/{{version}}/publishers/google/models/{{model}}:generateContent",
    getApiEndpoint: (context, params) => {
      return `https://aiplatform.clients6.google.com/${params['version']}/projects/${context.projectId}/locations/${context.region}/publishers/google/models/${params['model']}:generateContent`;
    },
    isStreaming: false,
    transformFn: null,
  },
 {
    name: "VertexGenAi:predict",
    patternForProxy: "https://aiplatform.googleapis.com/{{version}}/publishers/google/models/{{model}}:predict",
    getApiEndpoint: (context, params) => {
      return `https://aiplatform.clients6.google.com/${params['version']}/projects/${context.projectId}/locations/${context.region}/publishers/google/models/${params['model']}:predict`;
    },
    isStreaming: false,
    transformFn: null,
  },
 {
    name: "VertexGenAi:streamGenerateContent",
    patternForProxy: "https://aiplatform.googleapis.com/{{version}}/publishers/google/models/{{model}}:streamGenerateContent",
    getApiEndpoint: (context, params) => {
      return `https://aiplatform.clients6.google.com/${params['version']}/projects/${context.projectId}/locations/${context.region}/publishers/google/models/${params['model']}:streamGenerateContent`;
    },
    isStreaming: true,
    transformFn: (response) => {
        let normalizedResponse = response.trim();
        while (normalizedResponse.startsWith(',') || normalizedResponse.startsWith('[')) {
          normalizedResponse = normalizedResponse.substring(1).trim();
        }
        while (normalizedResponse.endsWith(',') || normalizedResponse.endsWith(']')) {
          normalizedResponse = normalizedResponse.substring(0, normalizedResponse.length - 1).trim();
        }

        if (!normalizedResponse.length) {
          return {result: null, inProgress: false};
        }

        if (!normalizedResponse.endsWith('}')) {
          return {result: normalizedResponse, inProgress: true};
        }

        try {
          const parsedResponse = JSON.parse(`${normalizedResponse}`);
          const transformedResponse = `data: ${JSON.stringify(parsedResponse)}\n\n`;
          return {result: transformedResponse, inProgress: false};
        } catch (error) {
          throw new Error(`Failed to parse response: ${error}.`);
        }
    },
  },
 {
    name: "ReasoningEngine:query",
    patternForProxy: "https://{{endpoint_location}}-aiplatform.googleapis.com/{{version}}/projects/{{project_id}}/locations/{{location_id}}/reasoningEngines/{{engine_id}}:query",
    getApiEndpoint: (context, params) => {
      return `https://${params['endpoint_location']}-aiplatform.clients6.google.com/v1beta1/projects/${params['project_id']}/locations/${params['location_id']}/reasoningEngines/${params['engine_id']}:query`;
    },
    isStreaming: false,
    transformFn: null,
  },
 {
    name: "ReasoningEngine:streamQuery",
    patternForProxy: "https://{{endpoint_location}}-aiplatform.googleapis.com/{{version}}/projects/{{project_id}}/locations/{{location_id}}/reasoningEngines/{{engine_id}}:streamQuery",
    getApiEndpoint: (context, params) => {
      return `https://${params['endpoint_location']}-aiplatform.clients6.google.com/v1beta1/projects/${params['project_id']}/locations/${params['location_id']}/reasoningEngines/${params['engine_id']}:streamQuery`;
    },
    isStreaming: true,
    transformFn: null,
  },
].map((client) => ({ ...client, patternInfo: parsePattern(client.patternForProxy) }));

// Uses Google Application Default Credentials (ADC).
// Users need to run "gcloud auth application-default login" in order to use the proxy.
const auth = new GoogleAuth({
  scopes: ['https://www.googleapis.com/auth/cloud-platform'],
});

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function parsePattern(pattern) {
  const paramRegex = /\{\{(.*?)\}\}/g;
  const params = [];
  const parts = [];
  let lastIndex = 0;
  let match;

  while ((match = paramRegex.exec(pattern)) !== null) {
    params.push(match[1]);
    const literalPart = pattern.substring(lastIndex, match.index);
    parts.push(escapeRegex(literalPart));
    parts.push(`(?<${match[1]}>[^/]+)`);
    lastIndex = paramRegex.lastIndex;
  }
  parts.push(escapeRegex(pattern.substring(lastIndex)));
  const regexString = parts.join('');

  return {regex: new RegExp(`^${regexString}$`), params};
}

function extractParams(patternInfo, url) {
  const match = url.match(patternInfo.regex);
  if (!match) return null;
  const params = {};
  patternInfo.params.forEach((paramName, index) => {
    params[paramName] = match[index + 1];
  });
  return params;
}

async function getAccessToken(res) {
  try {
    const authClient = await auth.getClient();
    const token = await authClient.getAccessToken();
    return token.token;
  } catch (error) {
    console.error('[Node Proxy] Authentication error:', error);
    if (!res) return null;
    if (error.code === 'ERR_GCLOUD_NOT_LOGGED_IN' || (error.message && error.message.includes('Could not load the default credentials'))) {
      res.status(401).json({
        error: 'Authentication Required',
        message: 'Google Cloud Application Default Credentials not found or invalid. Please run "gcloud auth application-default login" and try again.',
      });
    } else {
      res.status(500).json({ error: `Authentication failed: ${error.message}` });
    }
    return null;
  }
}

function getRequestHeaders(accessToken) {
  return {
    'Authorization': `Bearer ${accessToken}`,
    'X-Goog-User-Project': GOOGLE_CLOUD_PROJECT,
    'Content-Type': 'application/json',
  };
}

// ============================================================================
// ADVANCED RECONNAISSANCE ENGINE - 7 Parallel Scanning Modules
// ============================================================================

// --- MODULE 1: Basic Recon (Headers, Tech Stack, Response Time) ---
async function basicRecon(url) {
  const startTime = Date.now();
  const response = await fetch(url, {
    method: 'GET',
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    },
    redirect: 'follow',
  });
  const responseTimeMs = Date.now() - startTime;

  const headers = {};
  for (const [key, value] of response.headers.entries()) {
    headers[key] = value;
  }

  const htmlChunk = await response.text();
  const headContent = htmlChunk.substring(0, 50000);

  const techStack = [];
  if (headers['x-powered-by']) techStack.push(headers['x-powered-by']);
  if (headers['server']) techStack.push(headers['server']);
  if (headContent.includes('react-dom') || headContent.includes('__NEXT_DATA__')) techStack.push('React');
  if (headContent.includes('wp-content') || headContent.includes('WordPress')) techStack.push('WordPress');
  if (headContent.includes('__NEXT_DATA__') || headContent.includes('_next/static')) techStack.push('Next.js');
  if (headContent.includes('Vue.js') || headContent.includes('vue.min.js')) techStack.push('Vue.js');
  if (headContent.includes('angular') || headContent.includes('ng-version')) techStack.push('Angular');
  if (headers['cf-ray'] || headContent.includes('cloudflare')) techStack.push('Cloudflare');
  if (headers['x-vercel-id']) techStack.push('Vercel');
  if (headers['x-amz-cf-id'] || headers['x-amz-request-id']) techStack.push('AWS');

  return {
    statusCode: response.status,
    responseTimeMs,
    headers,
    techStackDetected: [...new Set(techStack)],
    cookies: response.headers.raw()['set-cookie'] || [],
  };
}

// --- MODULE 2: SSL/TLS Certificate Analyzer ---
function sslAnalyzer(hostname) {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => resolve({ error: 'SSL check timed out' }), 8000);
    try {
      const socket = tls.connect(443, hostname, { servername: hostname, rejectUnauthorized: false }, () => {
        clearTimeout(timeout);
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;

        const result = {
          valid: authorized,
          protocol, // e.g. TLSv1.3
          issuer: cert.issuer ? (cert.issuer.O || cert.issuer.CN || 'Unknown') : 'Unknown',
          subject: cert.subject ? (cert.subject.CN || 'Unknown') : 'Unknown',
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
          daysUntilExpiry: cert.valid_to ? Math.floor((new Date(cert.valid_to) - new Date()) / (1000 * 60 * 60 * 24)) : null,
          serialNumber: cert.serialNumber || null,
          fingerprint256: cert.fingerprint256 || null,
          subjectAltNames: cert.subjectaltname ? cert.subjectaltname.split(', ').map(s => s.replace('DNS:', '')) : [],
          weakProtocol: protocol && (protocol === 'TLSv1' || protocol === 'TLSv1.1'),
        };
        socket.end();
        resolve(result);
      });
      socket.on('error', (err) => {
        clearTimeout(timeout);
        resolve({ error: err.message });
      });
    } catch (e) {
      clearTimeout(timeout);
      resolve({ error: e.message });
    }
  });
}

// --- MODULE 3: DNS Reconnaissance ---
async function dnsRecon(hostname) {
  const results = {};
  const lookups = [
    { type: 'A', fn: () => dns.resolve4(hostname) },
    { type: 'AAAA', fn: () => dns.resolve6(hostname) },
    { type: 'MX', fn: () => dns.resolveMx(hostname) },
    { type: 'TXT', fn: () => dns.resolveTxt(hostname) },
    { type: 'NS', fn: () => dns.resolveNs(hostname) },
    { type: 'CAA', fn: () => dns.resolveCaa(hostname) },
  ];

  await Promise.allSettled(lookups.map(async (lookup) => {
    try {
      results[lookup.type] = await lookup.fn();
    } catch (e) {
      results[lookup.type] = null;
    }
  }));

  // Extract security-relevant DNS info
  const txtRecords = (results.TXT || []).flat();
  const spfRecord = txtRecords.find(r => r.startsWith('v=spf1'));
  const dmarcLookup = await dns.resolveTxt(`_dmarc.${hostname}`).catch(() => []);
  const dmarcRecord = dmarcLookup.flat().find(r => r.startsWith('v=DMARC1'));

  return {
    hasSPF: !!spfRecord,
    spfRecord: spfRecord || null,
    hasDMARC: !!dmarcRecord,
    dmarcRecord: dmarcRecord || null,
    hasCAA: !!(results.CAA && results.CAA.length > 0),
  };
}

// --- MODULE 4: Open Port Scanner (Common Ports) ---
async function portScanner(hostname) {
  const COMMON_PORTS = [
    { port: 21, service: 'FTP' },
    { port: 22, service: 'SSH' },
    { port: 25, service: 'SMTP' },
    { port: 80, service: 'HTTP' },
    { port: 443, service: 'HTTPS' },
    { port: 3000, service: 'Dev Server' },
    { port: 3306, service: 'MySQL' },
    { port: 5432, service: 'PostgreSQL' },
    { port: 6379, service: 'Redis' },
    { port: 8080, service: 'HTTP Proxy' },
    { port: 8443, service: 'HTTPS Alt' },
    { port: 27017, service: 'MongoDB' },
  ];

  const results = await Promise.allSettled(
    COMMON_PORTS.map(({ port, service }) => {
      return new Promise((resolve) => {
        const socket = new net.Socket();
        socket.setTimeout(2000);
        socket.on('connect', () => {
          socket.destroy();
          resolve({ port, service, open: true });
        });
        socket.on('timeout', () => {
          socket.destroy();
          resolve({ port, service, open: false });
        });
        socket.on('error', () => {
          socket.destroy();
          resolve({ port, service, open: false });
        });
        socket.connect(port, hostname);
      });
    })
  );

  const openPorts = results
    .filter(r => r.status === 'fulfilled' && r.value.open)
    .map(r => r.value);

  // Flag dangerous ports (database, dev servers, etc.)
  const dangerousPorts = openPorts.filter(p =>
    [21, 22, 25, 3000, 3306, 5432, 6379, 27017].includes(p.port)
  );

  return { openPorts, dangerousPorts, totalScanned: COMMON_PORTS.length };
}

// --- MODULE 5: Sensitive Path Prober ---
async function sensitivePathProbe(baseUrl) {
  const SENSITIVE_PATHS = [
    { path: '/.env', risk: 'Critical', desc: 'Environment variables file - may contain API keys, DB passwords' },
    { path: '/.git/config', risk: 'Critical', desc: 'Git configuration - exposes repository structure' },
    { path: '/.git/HEAD', risk: 'Critical', desc: 'Git HEAD file - confirms git repo exposure' },
    { path: '/wp-login.php', risk: 'Medium', desc: 'WordPress login page - potential brute force target' },
    { path: '/wp-admin/', risk: 'Medium', desc: 'WordPress admin panel' },
    { path: '/admin', risk: 'Medium', desc: 'Admin panel' },
    { path: '/admin/', risk: 'Medium', desc: 'Admin panel (trailing slash)' },
    { path: '/.htaccess', risk: 'High', desc: 'Apache configuration - server config exposure' },
    { path: '/server-status', risk: 'High', desc: 'Apache server status - info leak' },
    { path: '/phpinfo.php', risk: 'High', desc: 'PHP info page - full server configuration disclosure' },
    { path: '/robots.txt', risk: 'Info', desc: 'Robots.txt - may reveal hidden paths' },
    { path: '/sitemap.xml', risk: 'Info', desc: 'Sitemap - site structure disclosure' },
    { path: '/.well-known/security.txt', risk: 'Info', desc: 'Security contact info (good practice)' },
    { path: '/api/swagger', risk: 'Medium', desc: 'Swagger API docs - API structure disclosure' },
    { path: '/api-docs', risk: 'Medium', desc: 'API documentation - API structure disclosure' },
    { path: '/graphql', risk: 'Medium', desc: 'GraphQL endpoint - introspection risk' },
    { path: '/debug', risk: 'High', desc: 'Debug endpoint - information disclosure' },
    { path: '/config.json', risk: 'High', desc: 'Config file - potential credential leak' },
    { path: '/backup.sql', risk: 'Critical', desc: 'SQL backup - full database disclosure' },
    { path: '/dump.sql', risk: 'Critical', desc: 'SQL dump - full database disclosure' },
  ];

  const results = await Promise.allSettled(
    SENSITIVE_PATHS.map(async ({ path, risk, desc }) => {
      try {
        const resp = await fetch(`${baseUrl}${path}`, {
          method: 'HEAD',
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
          },
          redirect: 'manual',
          signal: AbortSignal.timeout(5000),
        });
        return {
          path,
          risk,
          desc,
          statusCode: resp.status,
          exposed: resp.status >= 200 && resp.status < 400,
          contentType: resp.headers.get('content-type') || 'unknown',
        };
      } catch (e) {
        return { path, risk, desc, statusCode: null, exposed: false, error: e.message };
      }
    })
  );

  const findings = results
    .filter(r => r.status === 'fulfilled')
    .map(r => r.value);

  const exposed = findings.filter(f => f.exposed);
  const criticalExposed = exposed.filter(f => f.risk === 'Critical');
  const highExposed = exposed.filter(f => f.risk === 'High');

  return {
    exposedPaths: exposed,
    criticalExposedCount: criticalExposed.length,
    highExposedCount: highExposed.length,
    hasSecurityTxt: findings.some(f => f.path === '/.well-known/security.txt' && f.exposed),
    hasRobotsTxt: findings.some(f => f.path === '/robots.txt' && f.exposed),
  };
}

// --- MODULE 6: Cookie Security Analyzer ---
function cookieAnalyzer(rawCookies) {
  if (!rawCookies || rawCookies.length === 0) {
    return { cookies: [], issues: [], hasCookies: false };
  }

  const cookies = rawCookies.map(cookieStr => {
    const parts = cookieStr.split(';').map(p => p.trim());
    const [nameVal, ...attrs] = parts;
    const [name] = nameVal.split('=');
    const attrMap = {};
    attrs.forEach(attr => {
      const [key, val] = attr.split('=');
      attrMap[key.trim().toLowerCase()] = val ? val.trim() : true;
    });

    return {
      name: name.trim(),
      httpOnly: 'httponly' in attrMap,
      secure: 'secure' in attrMap,
      sameSite: attrMap['samesite'] || 'Not Set',
      path: attrMap['path'] || '/',
      domain: attrMap['domain'] || null,
    };
  });

  const issues = [];
  cookies.forEach(cookie => {
    if (!cookie.httpOnly) issues.push(`Cookie "${cookie.name}" missing HttpOnly flag - vulnerable to XSS theft`);
    if (!cookie.secure) issues.push(`Cookie "${cookie.name}" missing Secure flag - sent over unencrypted connections`);
    if (cookie.sameSite === 'Not Set' || cookie.sameSite === 'none') {
      issues.push(`Cookie "${cookie.name}" has weak SameSite policy - CSRF risk`);
    }
  });

  return { cookies, issues, hasCookies: true };
}

// --- MODULE 7: CORS Misconfiguration Checker ---
async function corsChecker(url) {
  const testOrigins = [
    'https://evil.com',
    'https://attacker.com',
    'null',
  ];

  const results = [];
  for (const origin of testOrigins) {
    try {
      const resp = await fetch(url, {
        method: 'OPTIONS',
        headers: {
          'Origin': origin,
          'Access-Control-Request-Method': 'GET',
          'User-Agent': 'Mozilla/5.0 BreachTracker/2.0 CORS-Check',
        },
        signal: AbortSignal.timeout(5000),
      });

      const acao = resp.headers.get('access-control-allow-origin');
      const acac = resp.headers.get('access-control-allow-credentials');

      results.push({
        testedOrigin: origin,
        allowedOrigin: acao,
        allowCredentials: acac === 'true',
        reflected: acao === origin,
        wildcard: acao === '*',
      });
    } catch (e) {
      results.push({ testedOrigin: origin, error: e.message });
    }
  }

  const misconfigured = results.some(r => r.reflected || (r.wildcard && r.allowCredentials));
  const reflectsOrigin = results.some(r => r.reflected);
  const wildcardWithCreds = results.some(r => r.wildcard && r.allowCredentials);

  return {
    results,
    misconfigured,
    reflectsOrigin,
    wildcardWithCreds,
    severity: wildcardWithCreds ? 'Critical' : reflectsOrigin ? 'High' : misconfigured ? 'Medium' : 'Low',
  };
}

// --- MODULE 8: WAF (Web Application Firewall) Detector ---
async function wafDetector(url) {
  try {
    const wafTestUrl = `${url}?test=<script>alert(1)</script>`;
    const response = await fetch(wafTestUrl, {
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      },
      signal: AbortSignal.timeout(5000),
    });

    const headers = {};
    for (const [key, value] of response.headers.entries()) {
      headers[key.toLowerCase()] = value.toLowerCase();
    }

    const htmlChunk = (await response.text()).substring(0, 5000).toLowerCase();
    let wafName = null;
    let detected = false;

    // Check Headers for WAF signatures
    if (headers['server']?.includes('cloudflare') || headers['cf-ray']) {
      wafName = 'Cloudflare';
      detected = true;
    } else if (headers['x-sucuri-id'] || headers['x-sucuri-cache']) {
      wafName = 'Sucuri';
      detected = true;
    } else if (headers['x-amz-cf-id'] || headers['server']?.includes('awselb')) {
      wafName = 'AWS WAF';
      detected = true;
    } else if (headers['server']?.includes('imperva') || headers['incap_ses']) {
      wafName = 'Imperva / Incapsula';
      detected = true;
    } else if (headers['server']?.includes('akamai')) {
      wafName = 'Akamai';
      detected = true;
    } 
    // Check Body for WAF signatures if it was blocked
    else if (response.status === 403 || response.status === 406) {
      if (htmlChunk.includes('cloudflare')) wafName = 'Cloudflare';
      else if (htmlChunk.includes('sucuri')) wafName = 'Sucuri';
      else if (htmlChunk.includes('imperva') || htmlChunk.includes('incapsula')) wafName = 'Imperva';
      else wafName = 'Generic WAF / IPS';
      detected = true;
    }

    return {
      detected,
      provider: wafName,
      blockedPayload: response.status === 403 || response.status === 406,
      statusCode: response.status
    };
  } catch (e) {
    return { detected: false, provider: null, error: e.message };
  }
}

// ============================================================================
// SCAN ENDPOINT - Orchestrates all modules in parallel
// ============================================================================

app.options('/api/scan', (req, res) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type');
  res.status(200).end();
});

app.post('/api/scan', async (req, res) => {
  res.header('Access-Control-Allow-Origin', '*');

  const { url, authorizationConsent } = req.body;
  if (!url) {
    return res.status(400).json({ error: 'URL is required' });
  }
  if (authorizationConsent !== true) {
    return res.status(403).json({
      success: false,
      error: 'Authorization consent is required before scanning this target.',
    });
  }

  try {
    const targetUrl = new URL(url);
    const hostname = targetUrl.hostname;
    const baseUrl = `${targetUrl.protocol}//${targetUrl.host}`;
    const isHttps = targetUrl.protocol === 'https:';

    console.log(`[Recon Engine] Starting full scan of ${url} (${hostname})`);
    const scanStart = Date.now();

    // Run ALL modules in parallel for maximum speed
    const [basic, ssl, dnsData, ports, paths, cors, waf] = await Promise.allSettled([
      basicRecon(url),
      isHttps ? sslAnalyzer(hostname) : Promise.resolve({ error: 'Not HTTPS - SSL scan skipped' }),
      dnsRecon(hostname),
      portScanner(hostname),
      sensitivePathProbe(baseUrl),
      corsChecker(url),
      wafDetector(baseUrl),
    ]);

    // Extract basic recon data (required)
    const basicData = basic.status === 'fulfilled' ? basic.value : {};
    
    // Analyze cookies from basic recon
    const cookieData = cookieAnalyzer(basicData.cookies || []);

    const totalScanTime = Date.now() - scanStart;

    const scanData = {
      targetUrl: url,
      hostname,
      scanTimestamp: new Date().toISOString(),
      totalScanTimeMs: totalScanTime,
      isHttps,

      // Module 1: Basic Recon
      statusCode: basicData.statusCode,
      responseTimeMs: basicData.responseTimeMs,
      headers: basicData.headers || {},
      techStackDetected: basicData.techStackDetected || [],

      // Module 2: SSL/TLS
      ssl: ssl.status === 'fulfilled' ? ssl.value : { error: 'SSL scan failed' },

      // Module 3: DNS
      dns: dnsData.status === 'fulfilled' ? dnsData.value : { error: 'DNS scan failed' },

      // Module 4: Open Ports
      ports: ports.status === 'fulfilled' ? ports.value : { error: 'Port scan failed' },

      // Module 5: Sensitive Paths
      paths: paths.status === 'fulfilled' ? paths.value : { error: 'Path scan failed' },

      // Module 6: Cookies
      cookies: cookieData,

      // Module 7: CORS
      cors: cors.status === 'fulfilled' ? cors.value : { error: 'CORS check failed' },

      // Module 8: WAF
      waf: waf.status === 'fulfilled' ? waf.value : { error: 'WAF check failed' },
    };

    console.log(`[Recon Engine] Full scan complete for ${url} in ${totalScanTime}ms`);
    console.log(`  ├─ Status: ${scanData.statusCode} | Response: ${scanData.responseTimeMs}ms`);
    console.log(`  ├─ SSL: ${scanData.ssl.protocol || scanData.ssl.error || 'N/A'} | Valid: ${scanData.ssl.valid ?? 'N/A'}`);
    console.log(`  ├─ DNS: SPF=${scanData.dns.hasSPF} DMARC=${scanData.dns.hasDMARC} CAA=${scanData.dns.hasCAA}`);
    console.log(`  ├─ Ports: ${scanData.ports.openPorts?.length || 0} open / ${scanData.ports.totalScanned || 0} scanned`);
    console.log(`  ├─ Paths: ${scanData.paths.exposedPaths?.length || 0} exposed (${scanData.paths.criticalExposedCount || 0} critical)`);
    console.log(`  ├─ Cookies: ${scanData.cookies.cookies?.length || 0} found, ${scanData.cookies.issues?.length || 0} issues`);
    console.log(`  ├─ CORS: ${scanData.cors.misconfigured ? 'MISCONFIGURED ⚠️' : 'OK ✅'}`);
    console.log(`  └─ WAF: ${scanData.waf.detected ? scanData.waf.provider : 'Not Detected ❌'}`);

    return res.json({ success: true, data: scanData });

  } catch (error) {
    console.error(`[Recon Engine] Scan Error for ${url}:`, error.message);
    return res.status(500).json({
      success: false,
      error: 'Failed to scan website. Target might be down or blocking bots.',
      details: error.message,
    });
  }
});

// --- Subdomain Discovery Endpoint ---
app.get('/api/subdomains', async (req, res) => {
  res.header('Access-Control-Allow-Origin', '*');
  const domain = req.query.domain;
  if (!domain) return res.status(400).json({ error: 'Domain parameter is required' });

  try {
    const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
    const crtshUrl = `https://crt.sh/?q=%25.${cleanDomain}&output=json`;
    
    console.log(`[Recon Engine] Fetching subdomains for ${cleanDomain} from crt.sh...`);
    const resp = await fetch(crtshUrl, { signal: AbortSignal.timeout(15000) });
    
    if (!resp.ok) throw new Error(`crt.sh returned ${resp.status}`);
    
    const data = await resp.json();
    const subdomains = new Set();
    
    data.forEach(entry => {
      if (entry.name_value) {
        entry.name_value.split('\n').forEach(name => {
          const cleanName = name.trim().toLowerCase();
          if (!cleanName.startsWith('*.') && cleanName !== cleanDomain) {
            subdomains.add(cleanName);
          }
        });
      }
    });

    const results = Array.from(subdomains);
    console.log(`[Recon Engine] Found ${results.length} subdomains for ${cleanDomain}`);
    
    return res.json({ success: true, subdomains: results });
  } catch (error) {
    console.error(`[Recon Engine] Subdomain error for ${domain}:`, error.message);
    return res.status(500).json({ success: false, error: 'Failed to discover subdomains', details: error.message });
  }
});

// --- Historical Tracking Endpoints ---

// 1. Save Scan Result
app.post('/api/save-scan', (req, res) => {
  res.header('Access-Control-Allow-Origin', '*');
  const { url, securityScore, performanceScore, criticalIssuesCount } = req.body;
  
  if (!url || securityScore === undefined) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  const cleanUrl = url.trim().toLowerCase();
  
  try {
    saveHistory({
      url: cleanUrl,
      security_score: securityScore,
      performance_score: performanceScore,
      critical_issues: criticalIssuesCount
    });
    res.json({ success: true });
  } catch (error) {
    console.error('[DB Error] Failed to save scan:', error);
    res.status(500).json({ error: 'Database error' });
  }
});

// 2. Retrieve Scan History (Last 30 Days trend)
app.get('/api/history', (req, res) => {
  res.header('Access-Control-Allow-Origin', '*');
  const url = req.query.url;
  
  if (!url) return res.status(400).json({ error: 'URL parameter is required' });

  const cleanUrl = url.trim().toLowerCase();
  
  try {
    const allHistory = getHistory();
    // Filter by URL, sort by timestamp ascending, and limit to last 30
    const rows = allHistory
      .filter(h => h.url === cleanUrl)
      .sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp))
      .slice(-30);
    
    // Format into Recharts trend format
    const trendData = rows.map(row => {
      const date = new Date(row.timestamp);
      return {
        date: date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }),
        score: row.security_score
      };
    });

    res.json({ success: true, history: trendData });
  } catch (error) {
    console.error('[DB Error] Failed to retrieve history:', error);
    res.status(500).json({ error: 'Database error' });
  }
});

// --- Proxy Endpoint ---
app.post('/api-proxy', async (req, res) => {

  // Check for the custom header added by the shim
  if (req.headers['x-app-proxy'] !== PROXY_HEADER) {
    return res.status(403).send('Forbidden: Request must originate from the Vertex App shim.');
  }

  const { originalUrl, method, headers, body } = req.body;
  if (!originalUrl) {
    return res.status(400).send('Bad Request: originalUrl is required.');
  }

  // 1. Find the matching API client
  const apiClient = API_CLIENT_MAP.find(p => {
    // We store extractedParams on req for use later if needed, though getVertexUrl takes it as arg.
    req.extractedParams = extractParams(p.patternInfo, originalUrl);
    return req.extractedParams !== null;
  });

  if (!apiClient) {
    console.error(`[Node Proxy] No API client handler found for URL: ${originalUrl}`);
    return res.status(404).json({ error: `No proxy handler found for URL: ${originalUrl}` });
  }

  const extractedParams = req.extractedParams;
  console.log(`[Node Proxy] Matched API client: ${apiClient.name}`);
  try {
    // 2. Get authenticated access token
    const accessToken = await getAccessToken(res);
    if (!accessToken) return;

    // 3. Construct the full API URL using env-set GOOGLE_CLOUD_PROJECT/LOCATION and extracted params
    const context = {projectId: GOOGLE_CLOUD_PROJECT, region: GOOGLE_CLOUD_LOCATION};
    const apiUrl = apiClient.getApiEndpoint(context, extractedParams);
    console.log(`[Node Proxy] Forwarding to Vertex API: ${apiUrl}`);

    // 4. Prepare headers for the API call
    const apiHeaders = getRequestHeaders(accessToken);

    const apiFetchOptions = {
      method: method || 'POST',
      headers: {...apiHeaders, ...headers},
      body: body ? body : undefined,
    };

    // 5. Make the call to the API
    const apiResponse = await fetch(apiUrl, apiFetchOptions);

    // 6. Respond to the client based on stream type
    if (apiClient.isStreaming) {
      console.log(`[Node Proxy] Sending STREAMING response for ${apiClient.name}`);
      // Set headers for a streaming JSON response
      res.writeHead(apiResponse.status, {
        'Content-Type': 'text/event-stream',
        'Transfer-Encoding': 'chunked',
        'Connection': 'keep-alive',
      });
      // Immediately send headers
      res.flushHeaders();

      if (!apiResponse.body) {
        console.error('[Node Proxy] Streaming response has no body.');
        return res.end(JSON.stringify({ error: 'Streaming response body is null' }));
      }

      const decoder = new TextDecoder();
      let deltaChunk = '';
      apiResponse.body.on('data', (encodedChunk) => {
        if (res.writableEnded) return; // Prevent writing after res.end()

        try {
          if (!apiClient.transformFn) {
            res.write(encodedChunk);
          } else {
            const decodedChunk = decoder.decode(encodedChunk, { stream: true });
            deltaChunk = deltaChunk + decodedChunk;

            const {result, inProgress} = apiClient.transformFn(deltaChunk);
            if (result && !inProgress) {
              deltaChunk = '';
              res.write(new TextEncoder().encode(result));
            }
          }
        } catch (error) {
          console.error(`[Node Proxy] Error processing streaming response for ${apiClient.name}`);
          console.error(error);
        }
      });

      apiResponse.body.on('end', () => {
        deltaChunk = '';
        console.log(`[Node Proxy] Vertex stream finished and all data processed for ${apiClient.name}`);
        res.end();
      });

      apiResponse.body.on('error', (streamError) => {
        console.error('[Node Proxy] Error from Vertex stream:', streamError);
        if (!res.writableEnded) {
          res.end(JSON.stringify({ proxyError: 'Stream error from Vertex AI', details: streamError.message }));
        }
      });

      res.on('error', (resError) => {
        console.error('[Node Proxy] Error writing to client response:', resError);
        // The source stream might need to be destroyed if an error occurs here.
        if (apiResponse.body && typeof apiResponse.body.destroy === 'function') {
             apiResponse.body.destroy(resError);
        }
      });
    } else {
      // Non-streaming response handling
      console.log(`[Node Proxy] Sending JSON response for ${apiClient.name}`);
      const data = await apiResponse.json();
      res.status(apiResponse.status).json(data);
    }
  } catch (error) {
    console.error(`[Node Proxy] Error proxying request for ${apiClient.name}`);
    console.error(error)
    res.status(500).json({ error: error });
  }
});

const server = app.listen(PORT, API_BACKEND_HOST, () => {
  console.log(`Vertex AI Backend listening at http://localhost:${PORT}`);
});


const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', async (request, socket, head) => {
  const url = new URL(request.url, `http://${request.headers.host}`);

  if (url.pathname === '/ws-proxy') {
    
    let targetUrl = url.searchParams.get('target');
    if (!targetUrl) {
      console.log('[Node Proxy] Missing target URL');
      socket.destroy();
      return;
    }

    if (targetUrl === 'wss://aiplatform.googleapis.com//ws/google.cloud.aiplatform.v1beta1.LlmBidiService/BidiGenerateContent') {
      const location = GOOGLE_CLOUD_LOCATION === 'global' ? 'us-central1' : GOOGLE_CLOUD_LOCATION;
      targetUrl = `wss://${location}-aiplatform.googleapis.com//ws/google.cloud.aiplatform.v1beta1.LlmBidiService/BidiGenerateContent`;
    } else {
      console.log('[Node Proxy] Invalid target URL');
      socket.destroy();
      return;
    }

    let accessToken;

    try {
      accessToken = await getAccessToken();
      if (!accessToken) throw new Error('No token');
    } catch (err) {
      console.log('[Node Proxy] Authentication failed');
      socket.destroy();
      return;
    }

    console.log(`[Node Proxy] Initiating upstream connection to: ${targetUrl}`);

    let upstreamWs;

    try {
      upstreamWs = new WebSocket(targetUrl, {
        headers: getRequestHeaders(accessToken)
      });
    } catch (e) {
      console.error('[Node Proxy] Invalid Upstream URL');
      socket.destroy();
      return;
    }

    const initialErrorHandler = (error) => {
      console.error('[Node Proxy] Upstream connection failed:', error);
      upstreamWs.removeEventListener('open', onUpstreamOpen);

      if (socket.writable) {
        socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        socket.destroy();
      }
    };

    upstreamWs.once('error', initialErrorHandler);

    // 5. Handle Successful Upstream Connection
    const onUpstreamOpen = () => {
      // Remove the "bootstrapping" error handler
      upstreamWs.removeListener('error', initialErrorHandler);

      // Perform the HTTP -> WebSocket upgrade for the Client
      wss.handleUpgrade(request, socket, head, (ws) => {

        upstreamWs.on('message', (data, isBinary) => {
          const logMsg = isBinary ? '<Binary Data>' : data.toString();
          console.log(`[Upstream -> Client] [${new Date().toISOString()}]: ${logMsg}`);

          if (ws.readyState === WebSocket.OPEN) {
            if (data === undefined || data === null) {
              console.warn('[Node Proxy] Attempted to send undefined/null data to client');
              return;
            }
            ws.send(data, { binary: isBinary });
          }
        });

        ws.on('message', (data, isBinary) => {
          const logMsg = isBinary ? '<Binary Data>' : data.toString();

          let dataJson = {};
          try {
            dataJson = JSON.parse(data.toString());
          } catch (error) {
            console.error('[Node Proxy] Failed to parse message from client:', error);
            ws.close(1011, 'Failed to parse message');
          }

          if (dataJson['setup']) {
            dataJson['setup']['model'] = `projects/${GOOGLE_CLOUD_PROJECT}/locations/${GOOGLE_CLOUD_LOCATION}/${dataJson['setup']['model']}`;
          }

          if (upstreamWs.readyState === WebSocket.OPEN) {
            upstreamWs.send(JSON.stringify(dataJson), { binary: false });
          }
        });

        upstreamWs.on('error', (error) => {
          console.error('[Node Proxy] Upstream error:', error);
          ws.close(1011, error.message);
        });

        upstreamWs.on('close', (code, reason) => {
          console.log(`[Node Proxy] Upstream closed: ${code} ${reason}`);
          if (ws.readyState === WebSocket.OPEN) {
            ws.close(code, reason);
          }
        });

        ws.on('error', (error) => {
          console.error('[Node Proxy] Client error:', error);
          upstreamWs.close(1011, error.message);
        });

        ws.on('close', (code, reason) => {
          console.log(`[Node Proxy] Client closed: ${code} ${reason}`);
          if (upstreamWs.readyState === WebSocket.OPEN) {
            upstreamWs.close(1000, reason);
          }
        });

        wss.emit('connection', ws, request);
      });
    };

    upstreamWs.once('open', onUpstreamOpen);

  } else {
    // Path did not match
    socket.destroy();
  }
});

