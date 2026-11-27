/**
 * Shared CJK-font bootstrap for the Playwright E2E runners.
 *
 * Chromium's bundled build has no CJK font, so Chinese UI text turns into tofu
 * boxes in screenshots. `e2e_fonts.py` resolves/installs a fontconfig pointing
 * at a real CJK font; this module exports it into process.env before launch.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function ensureCjkFontconfig() {
  if (process.env.FONTCONFIG_FILE && fs.existsSync(process.env.FONTCONFIG_FILE)) {
    return process.env.FONTCONFIG_FILE;
  }
  try {
    const conf = execFileSync(
      'python3',
      [path.join(__dirname, 'e2e_fonts.py'), '--print-config'],
      { encoding: 'utf8', timeout: 300000 },
    ).trim();
    if (conf) {
      process.env.FONTCONFIG_FILE = conf;
      console.log(`[e2e-fonts] FONTCONFIG_FILE=${conf}`);
      return conf;
    }
  } catch (err) {
    console.warn(`[e2e-fonts] CJK font bootstrap failed: ${err?.message || err}`);
  }
  return '';
}
