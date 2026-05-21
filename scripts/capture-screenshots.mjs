import { chromium } from 'playwright';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.join(__dirname, '..', 'docs', 'screenshots');
const baseUrl = 'http://127.0.0.1:5173/';

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });

await page.goto(baseUrl, { waitUntil: 'networkidle', timeout: 60000 });
await page.waitForTimeout(2500);
await page.screenshot({ path: path.join(outDir, 'dashboard-light.png'), fullPage: true });

await page.evaluate(() => {
  localStorage.setItem('breachFinderTheme', 'dark');
  document.documentElement.classList.add('dark');
});
await page.waitForTimeout(800);
await page.screenshot({ path: path.join(outDir, 'dashboard-dark.png'), fullPage: true });

await page.evaluate(() => {
  localStorage.setItem('breachFinderTheme', 'light');
  document.documentElement.classList.remove('dark');
});
await page.reload({ waitUntil: 'networkidle' });
await page.waitForTimeout(2000);
await page.locator('input[type="url"]').fill('https://example.com');
await page.screenshot({ path: path.join(outDir, 'hero-scan.png') });

await browser.close();
console.log('Screenshots saved to', outDir);
