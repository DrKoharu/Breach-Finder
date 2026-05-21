import { ScanReport } from './types';

export const initialMockReport: ScanReport = {
  securityScore: 65,
  performanceScore: 72,
  criticalIssuesCount: 2, // 1 Critical + 1 High
  trendData: [
    { date: '1 May', score: 45 },
    { date: '8 May', score: 48 },
    { date: '15 May', score: 55 },
    { date: '22 May', score: 62 },
    { date: '30 May', score: 65 },
  ],
  techStack: [
    { name: 'Nginx', version: '1.18.0' },
    { name: 'PHP', version: '7.4.3' },
    { name: 'React', version: '18.2.0' }
  ],
  vulnerabilities: [
    {
      id: 'vuln-1',
      title: '3 SQL Injection Points Detected',
      severity: 'Critical',
      description: 'Multiple endpoints are vulnerable to SQL injection. Attackers can manipulate database queries by injecting malicious SQL statements through user inputs.',
      impact: 'Complete database compromise. Attackers could read, modify, or delete sensitive user data, including passwords and personal information.',
      difficulty: 'Medium',
      endpoints: [
        '/api/v1/users/login (POST)',
        '/api/v1/products/search?q= (GET)',
        '/api/v1/orders/filter (POST)'
      ],
      recommendations: {
        executive: 'A critical flaw allows unauthorized access to our database across multiple search and login forms. This must be patched immediately to prevent potential data theft.',
        technical: 'Implement parameterized queries (Prepared Statements) or use a secure ORM for all database interactions across the identified endpoints. Avoid concatenating user input directly into SQL strings.',
        code: `// Vulnerable Code
const query = \`SELECT * FROM users WHERE username = '\${req.body.username}'\`;

// Patched Code (using parameterized queries)
const query = 'SELECT * FROM users WHERE username = $1';
const values = [req.body.username];
await db.query(query, values);`
      }
    },
    {
      id: 'vuln-2',
      title: 'Unencrypted Connection Detected (HTTP)',
      severity: 'High',
      description: 'The website is accessible via unencrypted HTTP. All data transmitted between the user and the server, including credentials and session tokens, is sent in plaintext.',
      impact: 'Man-in-the-Middle (MitM) attacks. Attackers on the same network can intercept, read, and modify traffic, leading to account takeover and data theft.',
      difficulty: 'Easy',
      recommendations: {
        executive: 'The website is not using a secure connection (HTTPS). This means user data can be intercepted. We must enforce secure connections immediately.',
        technical: 'Obtain and install an SSL/TLS certificate. Configure the web server to redirect all HTTP traffic (port 80) to HTTPS (port 443) using a 301 Permanent Redirect. Enable HSTS.',
        code: `# Nginx Redirect Configuration
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}`
      }
    },
    {
      id: 'vuln-3',
      title: 'Missing Security Headers',
      severity: 'Medium',
      description: 'The server response is missing several critical security headers: Content-Security-Policy, X-Frame-Options, and Strict-Transport-Security.',
      impact: 'Leaves the application vulnerable to Clickjacking, Cross-Site Scripting (XSS) mitigations bypass, and protocol downgrade attacks.',
      difficulty: 'Easy',
      endpoints: [
        'Global (All Responses)'
      ],
      recommendations: {
        executive: 'The server is missing standard security configurations that tell browsers how to protect our users. Adding these is a quick win for overall security.',
        technical: 'Configure the web server or application middleware to include standard security headers in all HTTP responses.',
        code: `// Express.js using Helmet
const helmet = require('helmet');
app.use(helmet());

// Or manual Nginx config
add_header X-Frame-Options "SAMEORIGIN";
add_header Content-Security-Policy "default-src 'self';";
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains";`
      }
    }
  ]
};
