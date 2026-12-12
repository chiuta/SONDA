// Rulează o scanare într-un proces Node separat, cu model de permisiuni (fără scriere pe disc, fără procese/worker-e),
// memorie limitată și timeout dur. Un scanner care descarcă conținut arbitrar nu trebuie să poată strica serverul.
import { fork } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { findChrome } from './render.js';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function runIsolated({ url, opts, active = false, onProgress = () => {}, timeoutMs = 180_000, memoryMb = 384 }) {
  return new Promise((resolve, reject) => {
    const child = fork(path.join(root, 'src', 'worker.js'), [], {
      execArgv: ['--permission', `--allow-fs-read=${root}`, `--max-old-space-size=${memoryMb}`,
        // randarea cere Chrome: permitem DOAR procese copil și scriere în directorul temporar
        ...(opts?.render ? ['--allow-child-process', `--allow-fs-write=${os.tmpdir()}`, `--allow-fs-read=${os.tmpdir()}`, `--allow-fs-read=${findChrome() ?? '/nonexistent'}`] : [])],
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'], env: { PATH: process.env.PATH, SONDA_OSV: process.env.SONDA_OSV ?? '' },
    });
    let done = false; let stderr = '';
    child.stderr.on('data', (d) => { if (stderr.length < 2000) stderr += d; });
    const end = (fn, v) => { if (done) return; done = true; clearTimeout(timer); child.kill('SIGKILL'); fn(v); };
    const timer = setTimeout(() => end(reject, new Error(`Scanare oprită: depășit timpul de ${timeoutMs / 1000}s`)), timeoutMs);
    child.on('message', (m) => {
      if (m.ready) child.send({ url, opts, active });
      else if (m.progress) onProgress({ message: m.progress });
      else if (m.result) end(resolve, m.result);
      else if (m.error) { const e = new Error(m.error); e.blocked = m.blocked; end(reject, e); }
    });
    child.on('exit', (code) => end(reject, new Error(`Procesul de scanare s-a oprit (cod ${code}). ${stderr.split('\n')[0] ?? ''}`)));
    child.on('error', (e) => end(reject, e));
  });
}
