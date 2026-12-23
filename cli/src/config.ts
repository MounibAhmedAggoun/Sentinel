import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_ISSUES_SHOWN = 5;

/**
 * The keys are the flag names in camelCase. Values are written as for the flag:
 * lists as one string ("80,443"), switches as true or false, numbers as numbers.
 * --allow-private is left out on purpose. It switches off the SSRF protection,
 * so only the command line can turn it on.
 */
const configSchema = z.strictObject({
  ports: z.string().optional(),
  expectedPorts: z.string().optional(),
  format: z.string().optional(),
  failOn: z.string().optional(),
  only: z.string().optional(),
  skip: z.string().optional(),
  probeLegacyTls: z.boolean().optional(),
  ct: z.boolean().optional(),
  baseline: z.string().optional(),
  suppressions: z.string().optional(),
  scope: z.string().optional(),
  userAgent: z.string().optional(),
  maxRedirects: z.number().optional(),
  dnsServer: z.string().optional(),
  maxDuration: z.number().optional(),
  timeout: z.number().optional(),
  concurrency: z.number().optional(),
});

export type Config = z.infer<typeof configSchema>;

export type ConfigOutcome = { ok: true; config: Config } | { ok: false; error: string };

/**
 * Reads a config file. Unknown keys and values of the wrong type are errors, so
 * a typo cannot silently change a scan. The values themselves are checked later,
 * by the same code that checks the flags. Never throws.
 */
export async function loadConfig(filePath: string): Promise<ConfigOutcome> {
  let text: string;
  try {
    const info = await stat(filePath);
    if (!info.isFile()) return { ok: false, error: 'not a regular file' };
    if (info.size > MAX_FILE_BYTES) return { ok: false, error: 'file is larger than 1 MB' };
    text = await readFile(filePath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return { ok: false, error: code === 'ENOENT' ? 'file not found' : 'could not read file' };
  }

  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return { ok: false, error: 'file is not valid JSON' };
  }

  const parsed = configSchema.safeParse(data);
  if (parsed.success) {
    const config = { ...parsed.data };
    const base = path.dirname(path.resolve(filePath));
    if (config.baseline !== undefined) config.baseline = path.resolve(base, config.baseline);
    if (config.suppressions !== undefined) {
      config.suppressions = path.resolve(base, config.suppressions);
    }
    if (config.scope !== undefined) config.scope = path.resolve(base, config.scope);
    return { ok: true, config };
  }

  const issues = parsed.error.issues
    .slice(0, MAX_ISSUES_SHOWN)
    .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`);
  const more = parsed.error.issues.length - issues.length;
  const suffix = more > 0 ? `; and ${more} more` : '';
  return { ok: false, error: `not a valid config file: ${issues.join('; ')}${suffix}` };
}

/**
 * Puts the config values into the options. A value given on the command line
 * always wins. Numbers become text, because the flag checks read text. Returns
 * a new object and the names of the options the config set.
 */
export function applyConfig<T extends Record<string, unknown>>(
  options: T,
  config: Config,
  sourceOf: (name: string) => string | undefined,
): { options: T; applied: string[] } {
  const merged: Record<string, unknown> = { ...options };
  const applied: string[] = [];

  for (const [key, value] of Object.entries(config)) {
    if (value === undefined) continue;
    if (sourceOf(key) === 'cli') continue;
    merged[key] = typeof value === 'number' ? String(value) : value;
    applied.push(key);
  }
  return { options: merged as T, applied };
}
