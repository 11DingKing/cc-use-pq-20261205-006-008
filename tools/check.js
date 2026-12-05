import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

let checked = 0;
for (const directory of ['bin', 'lib', 'tests', 'tools']) {
  const sources = readdirSync(directory, { recursive: true, withFileTypes: true });
  for (const source of sources) {
    if (source.isFile() && source.name.endsWith('.js')) {
      const path = join(source.parentPath, source.name);
      const processResult = spawnSync(process.execPath, ['--check', path], { stdio: 'inherit' });
      if (processResult.status !== 0) {
        throw processResult.error ?? new Error(`Syntax check failed for ${path}`);
      }
      checked++;
    }
  }
}
console.log(`Checked ${checked} JavaScript files`);
