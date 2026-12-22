/**
 * Render captured terminal output as a PNG, for the fallback deck.
 *
 *   node scripts/terminal-shot.mjs <input.txt> <output.png> "Title"
 *
 * The failure-path demos happen in a terminal, and a deck that has every
 * browser step but has to describe the terminal one in words is a deck that
 * will get waved through. This turns the real captured output into an image
 * beside the others.
 *
 * The text is inserted as `textContent`, never as HTML: it is output from a
 * program, and the whole point of this console is that program output is not
 * markup.
 */

import { chromium } from "@playwright/test";
import { readFile } from "node:fs/promises";

const [input, output, title = "terminal"] = process.argv.slice(2);
if (!input || !output) {
  console.error('usage: node scripts/terminal-shot.mjs <in.txt> <out.png> "Title"');
  process.exit(2);
}

const text = await readFile(input, "utf8");

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

await page.setContent(
  `<!doctype html><html><head><meta charset="utf-8"><style>
     :root { color-scheme: dark; }
     body { margin: 0; background: #0b0f14; color: #d6dde7;
            font: 13px/1.55 ui-monospace, "Cascadia Mono", Consolas, monospace; }
     header { padding: 14px 20px; border-bottom: 1px solid #273243; color: #9eabbf;
              font-size: 12px; letter-spacing: .08em; text-transform: uppercase; }
     pre { margin: 0; padding: 18px 20px; white-space: pre-wrap; word-break: break-word; }
   </style></head><body>
     <header id="t"></header><pre id="out"></pre>
   </body></html>`,
);
await page.evaluate(
  ([heading, body]) => {
    document.getElementById("t").textContent = heading;
    document.getElementById("out").textContent = body;
  },
  [title, text],
);

await page.screenshot({ path: output, fullPage: true });
console.log(`wrote ${output}`);
await browser.close();
