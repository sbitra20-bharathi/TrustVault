module.exports = {
  testEnvironment: 'node',
  transform: {
    '^.+\\.(ts|tsx|js|mjs)$': '<rootDir>/jest-esbuild-transformer.cjs',
  },
  transformIgnorePatterns: ['/node_modules/(?!(jose)/)'],
  testMatch: ['<rootDir>/tests/**/*.test.ts'],
  testTimeout: 30000,
};
