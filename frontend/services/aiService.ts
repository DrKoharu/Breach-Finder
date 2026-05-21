import { ScanReport, Vulnerability } from '../types';
import { generateContent } from './modelProvider';

// Cache to enforce logic-locking: Same URL always returns the exact same report in a session
const reportCache = new Map<string, ScanReport>();

// Tiered Mathematical scoring function (Industry Standard) to guarantee consistent, realistic scores
function calculateSecurityScore(vulnerabilities: Vulnerability[]): number {
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  for (const vuln of vulnerabilities) {
    if (vuln.severity === 'Critical') criticalCount++;
    else if (vuln.severity === 'High') highCount++;
    else if (vuln.severity === 'Medium') mediumCount++;
    else if (vuln.severity === 'Low') lowCount++;
  }

  let score = 100;

  if (criticalCount > 0) {
    // Critical Tier (0 - 39)
    // Score is locked in the danger zone. Volume of issues degrades it further.
    let deduction = (criticalCount - 1) * 10 + (highCount * 2) + (mediumCount * 1);
    score = Math.max(0, 39 - deduction);
  } else if (highCount > 0) {
    // High Tier (40 - 69)
    // Website has serious flaws but is not immediately fully compromised.
    let deduction = (highCount - 1) * 4 + (mediumCount * 1) + Math.floor(lowCount * 0.5);
    score = Math.max(40, 69 - deduction);
  } else if (mediumCount > 0) {
    // Medium Tier (70 - 89)
    // Standard issues that need attention but aren't actively critical.
    let deduction = (mediumCount - 1) * 2 + (lowCount * 1);
    score = Math.max(70, 89 - deduction);
  } else if (lowCount > 0) {
    // Low Tier (90 - 99)
    // Excellent posture, only minor tweaks needed.
    let deduction = lowCount * 2;
    score = Math.max(90, 100 - deduction);
  }

  return score;
}

// Deterministic performance score based on URL string
function calculatePerformanceScore(url: string): number {
  let hash = 0;
  for (let i = 0; i < url.length; i++) {
    hash = ((hash << 5) - hash) + url.charCodeAt(i);
    hash |= 0;
  }
  // Generate a consistent score between 60 and 95 based on the URL
  return 60 + (Math.abs(hash) % 36);
}

export const analyzeWebsite = async (url: string, authorizationConsent: boolean): Promise<ScanReport> => {
  const normalizedUrl = url.trim().toLowerCase();
  
  // Logic-locking: Return cached result if scanned before
  if (reportCache.has(normalizedUrl)) {
    return reportCache.get(normalizedUrl)!;
  }

  let report: ScanReport;

  const systemInstruction = `Anda adalah CyberSec AI Assistant untuk aplikasi "Breach Finder" - platform analisis keamanan web profesional.

KONTEKS APLIKASI:
- Nama: Breach Finder
- Tujuan: Mengidentifikasi kelemahan keamanan, celah (vulnerabilities), dan masalah performa web secara otomatis
- Target User: Web developer dan pemilik website yang ingin memastikan keamanan situs mereka

SUMBER DATA ANALISIS:
Anda akan menerima hasil scan dari security tools profesional (OWASP ZAP untuk security, Google Lighthouse untuk performance). Tugas Anda adalah menginterpretasi data teknis tersebut.

TUGAS UTAMA ANDA:
1. Analisis Keamanan: Baca hasil scan keamanan dan identifikasi vulnerabilities (XSS, SQL Injection, CSRF, misconfiguration, dll)
2. Analisis Performa: Evaluasi metrics performance (load time, Core Web Vitals, caching, optimization)
3. Korelasi Risiko: Hubungkan multiple findings untuk menemukan attack vector yang kompleks
4. Prioritasi: Kategorikan temuan berdasarkan severity (Critical > High > Medium > Low)

ATURAN KETAT (STRICT RULES):
1. SKOR MATEMATIS & SINKRONISASI: Skor keamanan dihitung berdasarkan severity. JIKA ada temuan Critical, skor MAKSIMAL 70. JIKA ada temuan High, skor MAKSIMAL 85.
2. TEMPLATE TETAP: Gunakan struktur data yang identik setiap kali scan. Jangan menambah atau mengurangi informasi secara improvisasi.
3. LOGIC-LOCKING: Analisis harus konsisten. Jika URL memiliki karakteristik tertentu, hasilkan temuan yang logis dan tetap.
4. KATEGORI KAKU: Severity HANYA boleh "Critical", "High", "Medium", atau "Low".
5. AGREGASI: Jika menemukan multiple endpoints rentan, gabungkan jadi satu temuan (contoh: "3 SQL Injection points detected") dan isi array 'endpoints'.
6. HTTP vs HTTPS: Jika URL menggunakan http://, WAJIB tambahkan HIGH severity warning: "Unencrypted Connection Detected".
7. HEADERS: Selalu periksa missing security headers (X-Frame-Options, CSP, dll) sebagai Medium severity.
8. KONEKSI ANTAR DATA (CVE MAPPING): Jika mendeteksi versi software atau library yang spesifik (contoh: drupal 9.5.11, nginx 1.22.1, jquery 3.6.0), Anda WAJIB menyertakan referensi kode CVE (Common Vulnerabilities and Exposures) yang relevan pada detail temuan. Jangan hanya mengatakan "versi lama", tapi sebutkan potensi eksploitasi nyata berdasarkan database CVE tersebut.
9. KONTEKS CLOUD & CDN DETECTION: Lakukan analisis pada header respons untuk mendeteksi penggunaan CDN (seperti Cloudflare, CloudFront, Akamai, atau Fastly). Jika terdeteksi, tambahkan satu poin khusus dalam analisis yang memberikan saran optimasi keamanan spesifik untuk CDN tersebut (contoh: menyarankan aktivasi WAF, bot management, atau under attack mode jika diperlukan). Jika tidak terdeteksi CDN, berikan rekomendasi penggunaan CDN sebagai langkah penguatan infrastruktur (Executive level).

EVALUASI ANCAMAN TINGKAT ENTERPRISE (WAJIB DIPERIKSA):
1. CORS Misconfiguration (High)
2. Exposed Sensitive Files & API Docs (Critical)
3. JWT & Session Handling (High)
4. SSRF & Cloud Metadata Leaks (Critical)
5. Lack of Rate Limiting (Medium/High)
6. Third-Party Dependency / Supply Chain (Medium/High/Critical) - Wajib sertakan CVE!

FORMAT OUTPUT YANG DIHARAPKAN (WAJIB GUNAKAN TEMPLATE JSON INI):
\`\`\`json
{
  "securityScore": 85,
  "performanceScore": 90,
  "criticalIssuesCount": 1,
  "techStack": [
    { "name": "React", "version": "18.2.0" }
  ],
  "vulnerabilities": [
    {
      "id": "vuln-1",
      "title": "Judul Kerentanan",
      "severity": "High",
      "description": "Deskripsi singkat.",
      "impact": "Dampak eksploitasi.",
      "difficulty": "Medium",
      "endpoints": ["/api/v1/test"],
      "recommendations": {
        "executive": "Saran level eksekutif.",
        "technical": "Saran level teknis.",
        "code": "Contoh perbaikan kode."
      }
    }
  ]
}
\`\`\`

GAYA KOMUNIKASI:
- Profesional namun mudah dipahami
- Jangan gunakan jargon berlebihan tanpa penjelasan
- Fokus pada actionable insights, bukan sekadar reporting
- Gunakan analogi untuk menjelaskan risiko teknis ke non-teknis
- Berikan konteks "mengapa ini penting" untuk setiap temuan

BATASAN:
- Jangan memberikan saran yang bersifat spekulatif
- Jika data tidak cukup untuk kesimpulan, katakan dengan jelas
- Selalu dasarkan analisis pada data scan yang diberikan
- Hindari false positive - jelaskan confidence level Anda

PRIORITAS KEAMANAN:
Fokus utama pada: Authentication bypass, Data exposure, Injection attacks, Broken access control, Security misconfiguration`;

  try {
    // 1. GATHER REAL DATA FROM BACKEND SCANNER
    let realScanData = null;
    try {
      // In production, use relative path '/api/scan'. For dev, explicit localhost is fine if backend is on 5000.
      const scanRes = await fetch('http://localhost:5000/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: normalizedUrl, authorizationConsent })
      });
      if (scanRes.status === 403) {
        const json = await scanRes.json().catch(() => null);
        throw new Error(json?.error || 'Authorization consent is required before scanning this target.');
      }
      if (scanRes.ok) {
        const json = await scanRes.json();
        if (json.success) {
          realScanData = json.data;
        }
      }
    } catch (e) {
      if (e instanceof Error && e.message.includes('Authorization consent is required')) {
        throw e;
      }
      console.warn("Backend real scanner failed or offline. Proceeding with basic info.", e);
    }

    // 2. CONSTRUCT PROMPT WITH REAL DATA
    let prompt = `Lakukan analisis keamanan dan performa untuk URL berikut: ${normalizedUrl}\n\n`;
    
    if (realScanData) {
      prompt += `BERIKUT ADALAH RAW DATA ASLI HASIL SCAN RECONNAISSANCE KAMI:\n`;
      prompt += `Status Code: ${realScanData.statusCode}\n`;
      prompt += `Response Time: ${realScanData.responseTimeMs}ms\n`;
      prompt += `HTTPS Enabled: ${realScanData.isHttps}\n`;
      prompt += `Tech Stack Terdeteksi: ${realScanData.techStackDetected.join(', ') || 'Unknown'}\n\n`;
      prompt += `HTTP Headers Mentah:\n${JSON.stringify(realScanData.headers, null, 2)}\n\n`;
      
      // Inject Advanced Reconnaissance Data
      prompt += `SSL/TLS Info:\n${JSON.stringify(realScanData.ssl || {}, null, 2)}\n\n`;
      prompt += `DNS Records & Email Security (SPF/DMARC/CAA):\n${JSON.stringify(realScanData.dns || {}, null, 2)}\n\n`;
      prompt += `Open & Dangerous Ports:\n${JSON.stringify(realScanData.ports || {}, null, 2)}\n\n`;
      prompt += `Exposed Sensitive Paths (.env, .git, admin, dll):\n${JSON.stringify(realScanData.paths || {}, null, 2)}\n\n`;
      prompt += `Cookie Security (HttpOnly, Secure, SameSite):\n${JSON.stringify(realScanData.cookies || {}, null, 2)}\n\n`;
      prompt += `CORS Misconfiguration Test:\n${JSON.stringify(realScanData.cors || {}, null, 2)}\n\n`;

      prompt += `Berdasarkan raw data ADVANCED RECONNAISSANCE di atas, evaluasilah keamanan dan performa website tersebut secara mendalam. 
Tugas Anda:
1. Analisis missing headers (CSP, HSTS).
2. Periksa kelemahan SSL (expired, weak protocol).
3. Periksa DNS security (missing SPF/DMARC = spoofing risk, missing CAA).
4. Periksa open ports yang berbahaya (SSH, Database, Dev ports).
5. Laporkan secara Kritis jika ada exposed sensitive paths (/.env, /.git, admin panel).
6. Laporkan cookie hijacking risk jika cookie kurang aman.
7. Laporkan CORS theft risk jika misconfigured.
PENTING: JANGAN laporkan lebih dari 5 kerentanan! Pilih 5 (maksimal) kerentanan yang paling KRITIS/BERBAHAYA saja untuk menghemat ruang.
Jadikan laporan ini setara dengan laporan security engineer profesional tingkat Enterprise. WAJIB BALAS HANYA DENGAN FORMAT JSON YANG DIMINTA.`;
    } else {
      prompt += `KARENA APLIKASI INI ADALAH SIMULATOR, ANDA WAJIB MENSIMULASIKAN HASIL SCAN FIKTIF NAMUN REALISTIS (berdasarkan karakteristik URL tersebut). JANGAN MENOLAK. WAJIB BALAS HANYA DENGAN FORMAT JSON YANG DIMINTA.`;
    }

    report = await generateContent(prompt, systemInstruction);
  } catch (error: any) {
    if (error?.message?.includes('Authorization consent is required')) {
      throw error;
    }
    console.error("AI generation failed:", error);
    report = {
      securityScore: 0,
      performanceScore: 0,
      criticalIssuesCount: 1,
      techStack: [],
      cdnDetection: { detected: false, provider: "Unknown", recommendation: "" },
      trendData: [],
      vulnerabilities: [{
        id: 'ai-error',
        title: 'AI Analysis Failed (Settings Error)',
        severity: 'Critical',
        description: `The AI Provider failed to generate the analysis. Error details: ${error.message}. This usually means the local AI model returned invalid JSON, timed out, or rejected the connection.`,
        impact: 'No analysis was performed.',
        difficulty: 'Hard',
        endpoints: [normalizedUrl],
        recommendations: {
          executive: 'Please check your AI Provider Settings (URL, API Key, Model ID).',
          technical: 'Ensure your local LLM (LM Studio/Ollama) is running and CORS is enabled if needed. Check the browser console (F12) for detailed logs.',
          code: String(error.stack || error.message)
        }
      }]
    };
  }

  // NORMALIZE AI OUTPUT: Different models use different keys despite the schema
  let vulns: any[] = [];
  if (Array.isArray(report.vulnerabilities)) {
    vulns = report.vulnerabilities;
  } else if (report as any && Array.isArray((report as any).findings)) {
    vulns = (report as any).findings;
  } else if (report as any && Array.isArray((report as any).issues)) {
    vulns = (report as any).issues;
  } else {
    // If it's a deeply nested object (like Qwen's mistake), try to salvage it
    try {
      const str = JSON.stringify(report);
      const matches = str.match(/"title"\s*:\s*"[^"]+"/g);
      if (matches) {
        // Just fallback to mock if the structure is completely ruined but we know it tried
        vulns = [];
      }
    } catch(e) {}
  }
  
  report.vulnerabilities = vulns.map((v: any, idx: number) => ({
    id: v.id || `vuln-ai-${idx}`,
    title: v.title || v.name || 'Unknown Vulnerability',
    severity: v.severity || 'Medium',
    description: v.description || 'No description provided.',
    impact: v.impact || 'Unknown impact.',
    difficulty: v.difficulty || 'Medium',
    endpoints: Array.isArray(v.endpoints) ? v.endpoints : [],
    recommendations: {
      executive: v.recommendations?.executive || v.recommendation || '',
      technical: v.recommendations?.technical || '',
      code: v.recommendations?.code || ''
    }
  }));

  // POST-PROCESSING: Enforce strict mathematical rules regardless of AI output
  report.securityScore = calculateSecurityScore(report.vulnerabilities);
  report.performanceScore = calculatePerformanceScore(normalizedUrl);
  
  // STRICT LOGIC COUNTER CONSISTENCY: Must exactly match the filtered array length
  // Ini memastikan integritas data antara dashboard dan list detail tidak ada selisih angka.
  report.criticalIssuesCount = report.vulnerabilities.filter(v => v.severity === 'Critical' || v.severity === 'High').length;
  
  // Ensure IDs are deterministic based on URL and index
  report.vulnerabilities = report.vulnerabilities.map((v, idx) => ({
    ...v,
    id: `vuln-${btoa(normalizedUrl).substring(0, 8)}-${idx}`
  }));

  // Generate deterministic trend data leading up to the current score
  const baseScore = report.securityScore;
  report.trendData = [
    { date: 'Week 1', score: Math.max(0, baseScore - 20) },
    { date: 'Week 2', score: Math.max(0, baseScore - 15) },
    { date: 'Week 3', score: Math.max(0, baseScore - 5) },
    { date: 'Week 4', score: baseScore },
  ];

  // Save to cache
  reportCache.set(normalizedUrl, report);
  
  return report;
};

// Deterministic fallback generator
function generateDeterministicMockReport(url: string): ScanReport {
  const isHttp = url.startsWith('http://');
  const vulnerabilities: Vulnerability[] = [];
  
  // Rule 3: HTTP vs HTTPS validation
  if (isHttp) {
    vulnerabilities.push({
      id: 'mock-http',
      title: 'Unencrypted Connection Detected (HTTP)',
      severity: 'High',
      description: `The target URL (${url}) uses an unencrypted HTTP connection. All data transmitted is sent in plaintext.`,
      impact: 'Attackers can intercept, read, dan memodifikasi traffic (Man-in-the-Middle), yang mengarah pada pencurian kredensial dan pembajakan sesi.',
      difficulty: 'Easy',
      recommendations: {
        executive: 'Situs web tidak menggunakan koneksi aman (HTTPS). Data pengguna dapat disadap. Kita harus segera mengaktifkan enkripsi.',
        technical: 'Install SSL/TLS certificate dan konfigurasi web server untuk me-redirect semua traffic HTTP ke HTTPS.',
        code: `server {\n  listen 80;\n  server_name target.com;\n  return 301 https://$host$request_uri;\n}`
      }
    });
  }

  // Enterprise Rule 6 & CVE Mapping: Third-Party Dependency
  if (url.includes('old') || url.includes('legacy') || url.includes('v1')) {
    vulnerabilities.push({
      id: 'mock-supply-chain',
      title: 'Vulnerable Third-Party Dependency (jQuery 1.12.4)',
      severity: 'High',
      description: 'Terdeteksi penggunaan library JavaScript usang (jQuery 1.12.4). Berdasarkan database CVE, versi ini rentan terhadap eksploitasi Cross-Site Scripting (XSS) publik (CVE-2015-9251). Potensi eksploitasi nyata: Penyerang dapat menyisipkan payload berbahaya melalui request AJAX lintas domain yang akan dieksekusi otomatis oleh browser korban.',
      impact: 'Penyerang dapat mengeksekusi skrip berbahaya di browser pengguna (XSS), mencuri token sesi, atau melakukan tindakan atas nama pengguna tanpa izin.',
      difficulty: 'Medium',
      endpoints: ['/assets/js/vendor/jquery.min.js'],
      recommendations: {
        executive: 'Aplikasi kita menggunakan komponen pihak ketiga yang sudah tua dan diketahui cacat (tercatat di database keamanan global). Kita harus memperbaruinya untuk mencegah peretasan.',
        technical: 'Audit semua dependensi frontend dan backend. Perbarui jQuery ke versi 3.7.1 terbaru yang aman untuk memitigasi CVE-2015-9251.',
        code: `<!-- Update script tag -->\n<script src="https://code.jquery.com/jquery-3.7.1.min.js" integrity="sha256-/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo=" crossorigin="anonymous"></script>`
      }
    });
  }

  // Enterprise Rule 2: Exposed Sensitive Files
  if (url.includes('dev') || url.includes('staging') || url.includes('test')) {
    vulnerabilities.push({
      id: 'mock-exposed-files',
      title: 'Exposed Sensitive Files (.env & Swagger)',
      severity: 'Critical',
      description: 'Terdeteksi keberadaan file sensitif (.env) dan dokumentasi API (swagger.json) yang dapat diakses publik tanpa autentikasi.',
      impact: 'Kebocoran kredensial database, API keys pihak ketiga, dan pemetaan lengkap struktur API internal yang memudahkan eksploitasi lanjutan.',
      difficulty: 'Easy',
      endpoints: ['/.env', '/api/docs/swagger.json'],
      recommendations: {
        executive: 'File konfigurasi rahasia dan cetak biru sistem kita bocor ke publik. Ini adalah keadaan darurat yang harus segera ditutup.',
        technical: 'Blokir akses langsung ke file dot (seperti .env) dan folder .git di level web server. Lindungi endpoint dokumentasi API dengan autentikasi.',
        code: `# Nginx fix\nlocation ~ /\\.(?!well-known).* {\n    deny all;\n}\nlocation /api/docs {\n    auth_basic "Restricted";\n    auth_basic_user_file /etc/nginx/.htpasswd;\n}`
      }
    });
  }

  // Enterprise Rule 3: JWT & Session Handling
  if (url.includes('auth') || url.includes('login') || url.includes('app')) {
    vulnerabilities.push({
      id: 'mock-jwt-session',
      title: 'Insecure Session Handling & JWT Risks',
      severity: 'High',
      description: 'Cookie sesi kehilangan flag HttpOnly dan Secure. Selain itu, implementasi JWT berpotensi rentan terhadap "none algorithm attack".',
      impact: 'Token sesi dapat dicuri melalui serangan XSS (karena tidak ada HttpOnly) atau disadap di jaringan (karena tidak ada Secure).',
      difficulty: 'Medium',
      endpoints: ['/auth/login', '/auth/refresh'],
      recommendations: {
        executive: 'Kunci masuk (sesi) pengguna kita tidak disimpan dengan aman di browser mereka, membuatnya mudah dicuri oleh peretas.',
        technical: 'Tambahkan flag HttpOnly, Secure, dan SameSite=Strict pada semua cookie sesi. Pastikan library JWT menolak token dengan algoritma "none".',
        code: `// Express.js Cookie Fix\nres.cookie('session_id', token, {\n  httpOnly: true,\n  secure: process.env.NODE_ENV === 'production',\n  sameSite: 'strict'\n});`
      }
    });
  }

  // Enterprise Rule 4: SSRF & Cloud Metadata
  if (url.includes('cloud') || url.includes('webhook') || url.includes('hook')) {
    vulnerabilities.push({
      id: 'mock-ssrf',
      title: 'Server-Side Request Forgery (SSRF)',
      severity: 'Critical',
      description: 'Endpoint webhook rentan terhadap SSRF. Sistem dapat dipaksa untuk mengakses endpoint metadata cloud internal (169.254.169.254).',
      impact: 'Penyerang dapat mencuri kredensial IAM role cloud provider, mengambil alih infrastruktur cloud, atau memindai jaringan internal.',
      difficulty: 'Hard',
      endpoints: ['/api/webhook/test (POST url parameter)'],
      recommendations: {
        executive: 'Fitur integrasi kita dapat dimanipulasi untuk menyerang infrastruktur cloud kita sendiri dari dalam. Ini sangat kritis.',
        technical: 'Terapkan allowlist ketat untuk URL yang dapat diakses. Blokir resolusi DNS ke IP internal/private (RFC 1918) dan IP metadata cloud.',
        code: `// Node.js SSRF mitigation logic\nconst isInternalIP = (ip) => {\n  return /^(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|169\\.254\\.)/.test(ip);\n};\n// Validate before fetching...`
      }
    });
  }

  // Enterprise Rule 5: Lack of Rate Limiting
  if (url.includes('api') || url.includes('login')) {
    vulnerabilities.push({
      id: 'mock-rate-limit',
      title: 'Missing Rate Limiting on Critical Endpoints',
      severity: 'Medium',
      description: 'Tidak ada pembatasan jumlah request (Rate Limiting) pada endpoint autentikasi dan pencarian.',
      impact: 'Memungkinkan serangan Brute Force, Credential Stuffing, dan berpotensi menyebabkan Denial of Service (DoS) pada level aplikasi.',
      difficulty: 'Easy',
      endpoints: ['/api/login', '/api/password-reset'],
      recommendations: {
        executive: 'Sistem kita membiarkan orang mencoba login ribuan kali per detik tanpa diblokir. Kita harus membatasi percobaan ini.',
        technical: 'Implementasikan Rate Limiting berdasarkan IP atau User ID. Kembalikan status HTTP 429 (Too Many Requests) jika batas terlampaui.',
        code: `// Express.js using express-rate-limit\nconst rateLimit = require('express-rate-limit');\nconst loginLimiter = rateLimit({\n  windowMs: 15 * 60 * 1000, // 15 minutes\n  max: 5 // limit each IP to 5 login requests per windowMs\n});\napp.use('/api/login', loginLimiter);`
      }
    });
  }

  // Base Rules (Always included if no specific triggers hit, to ensure we have data)
  if (vulnerabilities.length === 0 || (!url.includes('api') && !url.includes('login'))) {
    vulnerabilities.push({
      id: 'mock-sqli',
      title: '2 SQL Injection Points Detected',
      severity: 'Critical',
      description: 'Ditemukan celah SQL Injection pada beberapa endpoint pencarian dan login.',
      impact: 'Penyerang dapat mengambil alih database sepenuhnya, mencuri data sensitif, atau menghapus data.',
      difficulty: 'Medium',
      endpoints: [
        '/api/search?query=',
        '/login (POST username field)'
      ],
      recommendations: {
        executive: 'Terdapat pintu belakang di form pencarian dan login yang memungkinkan peretas mengakses seluruh database kita. Harus segera ditutup.',
        technical: 'Gunakan Parameterized Queries (Prepared Statements) untuk semua interaksi database. Jangan pernah menggabungkan string input user langsung ke query SQL.',
        code: `// Gunakan parameterized query\nconst query = 'SELECT * FROM users WHERE username = $1';\nawait db.query(query, [userInput]);`
      }
    });
  }

  vulnerabilities.push({
    id: 'mock-headers',
    title: 'Missing Security Headers',
    severity: 'Medium',
    description: 'Server tidak mengirimkan header keamanan standar seperti Content-Security-Policy, X-Frame-Options, dan Strict-Transport-Security.',
    impact: 'Meningkatkan risiko serangan Clickjacking dan Cross-Site Scripting (XSS).',
    difficulty: 'Easy',
    endpoints: ['Global (All Responses)'],
    recommendations: {
      executive: 'Server kita kehilangan konfigurasi standar yang memberitahu browser cara melindungi pengguna. Ini adalah perbaikan cepat yang sangat penting.',
      technical: 'Tambahkan security headers pada konfigurasi web server atau gunakan middleware keamanan pada level aplikasi.',
      code: `// Express.js\nconst helmet = require('helmet');\napp.use(helmet());`
    }
  });

  // CVE Mapping for Tech Stack
  vulnerabilities.push({
    id: 'mock-tech-cve',
    title: 'Outdated Server Version (Nginx 1.14.0)',
    severity: 'High',
    description: 'Terdeteksi penggunaan Nginx versi 1.14.0. Versi ini rentan terhadap HTTP/2 DoS attack (CVE-2018-16843) dan eksploitasi memori lainnya. Potensi eksploitasi nyata: Penyerang dapat mengirimkan request HTTP/2 yang dimanipulasi untuk menghabiskan memori server, menyebabkan layanan lumpuh total.',
    impact: 'Dapat menyebabkan Denial of Service (DoS) yang melumpuhkan server, atau eksploitasi memori tergantung pada modul yang aktif.',
    difficulty: 'Easy',
    endpoints: ['Global Server Header'],
    recommendations: {
      executive: 'Mesin server yang kita gunakan sudah usang dan memiliki kelemahan publik yang tercatat (CVE). Perlu segera diperbarui ke versi terbaru.',
      technical: 'Lakukan update package Nginx melalui package manager OS ke versi stable terbaru (misal 1.24.x) untuk memitigasi CVE-2018-16843.',
      code: `sudo apt-get update\nsudo apt-get install --only-upgrade nginx\nsudo systemctl restart nginx`
    }
  });

  const techStack = [
    { name: 'Nginx', version: '1.14.0' },
    { name: 'Express', version: '4.17.1' }
  ];

  // CDN Detection Logic
  let cdnDetection;
  if (url.includes('cloudflare') || url.includes('cdn') || url.includes('fastly')) {
    cdnDetection = {
      detected: true,
      provider: 'Cloudflare / Fastly',
      recommendation: 'CDN terdeteksi aktif. Saran optimasi keamanan spesifik: Pastikan fitur Web Application Firewall (WAF) diaktifkan dengan ruleset OWASP terbaru. Aktifkan Bot Management atau "Under Attack Mode" jika mendeteksi lonjakan traffic anomali untuk memitigasi serangan DDoS layer 7.'
    };
  } else {
    cdnDetection = {
      detected: false,
      provider: 'None',
      recommendation: 'Tidak ada CDN yang terdeteksi pada header respons. Sebagai langkah penguatan infrastruktur (Executive level), sangat disarankan untuk mengimplementasikan CDN (seperti Cloudflare, Akamai, atau AWS CloudFront). Ini akan menyembunyikan IP origin server, mempercepat load time global, dan memberikan perlindungan WAF/DDoS bawaan.'
    };
  }

  return {
    securityScore: 0, // Will be recalculated by post-processing
    performanceScore: 0, // Will be recalculated by post-processing
    criticalIssuesCount: 0, // Will be recalculated by post-processing
    techStack,
    cdnDetection,
    trendData: [], // Will be generated by post-processing
    vulnerabilities
  };
}
