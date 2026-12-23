import { describe, expect, it } from 'vitest';
import { getDashboardAssets } from './index.js';

describe('@sentinel/frontend dashboard assets', () => {
  it('references the external script without inline script blocks', () => {
    const { html } = getDashboardAssets();

    expect(html).toContain('<script src="/app.js"></script>');
    expect(html).not.toMatch(/<script(?:\s[^>]*)?>[\s\S]+?<\/script>/i);
  });

  it('never uses unsafe HTML DOM sinks in client code', () => {
    const { js } = getDashboardAssets();

    for (const forbidden of [
      'innerHTML',
      'outerHTML',
      'insertAdjacentHTML',
      'document.write',
      'eval(',
      'new Function',
    ]) {
      expect(js, forbidden).not.toContain(forbidden);
    }
    expect(js).toContain('textContent');
  });
});
