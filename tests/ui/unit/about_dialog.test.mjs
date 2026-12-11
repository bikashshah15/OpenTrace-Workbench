// About dialog (wide, two diagrams and five steps) and the BOMBridge-free user-facing copy. Pure string checks; no browser.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ABOUT, ABOUT_DIAGRAM, INFO, STEP_COPY, LAYER_NOTE } from '../../../src/ui/lib/copy.js';

test('About: architecture and source analysis diagrams with alt text and full-size links', () => {
  assert.equal(ABOUT_DIAGRAM, '/static/assets/opentrace-architecture.png');
  const diagrams = [...ABOUT.matchAll(/<img src="([^"]+)" width="(\d+)" height="(\d+)" alt="([^"]+)">/g)];
  assert.deepEqual(diagrams.map(([, src, width, height]) => [src, width, height]), [
    [ABOUT_DIAGRAM, '1800', '959'],
    ['/static/assets/opentrace-source-analysis.webp', '1293', '561'],
  ]);
  const captions = [...ABOUT.matchAll(/<figcaption><span>[^<]+<\/span><a href="([^"]+)" target="_blank" rel="noopener">Open full-size [^<]+<\/a><\/figcaption>/g)];
  assert.deepEqual(captions.map(([, href]) => href), diagrams.map(([, src]) => src));
  for (const [, src] of diagrams) {
    assert.ok(ABOUT.includes(`<a href="${src}" target="_blank" rel="noopener"><img src="${src}"`));
    assert.ok(statSync(join('src/ui', src.replace('/static/', ''))).isFile());
  }
  assert.ok(captions[1].index < ABOUT.indexOf('<ol>'));
});
test('About: five steps distinguish source-to-inventory checks, candidate links, and advisory matches', () => {
  const steps = [...ABOUT.matchAll(/<li><strong>([^<]+)<\/strong>/g)].map((m) => m[1]);
  assert.deepEqual(steps, ['Pin the repository revision.', 'Generate inventories and collect source evidence.', 'Check source evidence and investigate links.', 'Look up dependency advisories.', 'Review the evidence.']);
  assert.match(ABOUT, /Use <strong>Scan<\/strong> to analyze a public GitHub repository when live scanning is available, or <strong>Demo<\/strong> to explore the recorded Frigate scan\./);
  assert.match(ABOUT, /It also identifies candidate links across inventories and shows the evidence behind each link for further investigation\./);
  assert.match(ABOUT, /Which code or models actually ran remains unverified\./);
  assert.doesNotMatch(ABOUT, /BOMBridge|remain planned/);
});
test('About opens in the wide dialog (same layout as the artifact preview)', () => {
  assert.match(readFileSync('src/ui/app.js', 'utf8'), /modal\('How OpenTrace works', ABOUT, true\)/);
});
test('no BOMBridge name or "Backend integration remains planned" in user-facing UI source', () => {
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? (e.name === 'vendor' ? [] : walk(join(d, e.name))) : [join(d, e.name)]));
  for (const f of walk('src/ui').filter((p) => /\.(js|css|html)$/.test(p))) { const t = readFileSync(f, 'utf8'); assert.doesNotMatch(t, /BOMBridge/, f); assert.doesNotMatch(t, /Backend integration remains planned/, f); }
  assert.match(INFO.graphs, /source-to-inventory comparisons/); assert.match(LAYER_NOTE.bom, /^Inventory assessment evidence connections/);
  assert.ok(STEP_COPY.every((s) => !/BOMBridge/.test(s)));
});
test('Overview of each derived artifact uses its Evidence-tab label; filenames and the assessment facts are kept', () => {
  const app = readFileSync('src/ui/app.js', 'utf8');
  assert.match(app, /'bombridge-result\.json': 'Inventory assessment record', 'source-declarations\.json': 'Source evidence', 'advisory-lookup\.json': 'Advisory lookup record'/);
  assert.match(app, /DERIVED_LABEL\[name\] \|\| name/); assert.match(app, /Recorded inventory information and any checks included in the assessment\./);
  assert.match(app, /<dt>Findings<\/dt>/);
});
