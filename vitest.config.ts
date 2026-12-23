import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['{core,scanner,cli,api,frontend}/{src,test}/**/*.test.ts'],
    passWithNoTests: true,
    coverage: {
      provider: 'v8',
      include: ['{core,scanner,cli}/src/**/*.ts'],
      exclude: ['**/*.test.ts'],
      reporter: ['text', 'json-summary', 'lcov'],
    },
  },
});
