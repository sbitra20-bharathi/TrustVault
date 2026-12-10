const esbuild = require('esbuild');

module.exports = {
  process(sourceText, sourcePath) {
    if (sourcePath.endsWith('.json')) {
      return {
        code: `module.exports = ${sourceText};`,
      };
    }

    const loader = sourcePath.endsWith('.tsx')
      ? 'tsx'
      : sourcePath.endsWith('.ts')
        ? 'ts'
        : 'js';

    const result = esbuild.transformSync(sourceText, {
      loader,
      format: 'cjs',
      target: 'node22',
      sourcemap: 'inline',
      sourcefile: sourcePath,
    });

    return {
      code: result.code,
    };
  },
};
