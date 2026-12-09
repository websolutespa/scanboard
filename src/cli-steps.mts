/**
 * Step logging shared by the long-running CLI scripts (codeql.mts, gitleaks.mts, sonarqube.mts): every line carries
 * the clock time and the time since start, and each numbered step logs its own duration. Also opening a page in the
 * browser (run.mts, sonarqube.mts).
 */
import { spawn } from 'node:child_process';

/** 850ms · 12.3s · 4m 5s */
export function fmt(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  if (ms < 59_950) return `${(ms / 1000).toFixed(1)}s`;
  const s = Math.round(ms / 1000); // round once: 119.6 s is 2m 0s, not 1m 60s
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

export function createSteps(total: number) {
  const t0 = performance.now();
  let n = 0;
  const elapsed = () => performance.now() - t0;

  function log(msg: string) {
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    console.log(`[${time} +${fmt(elapsed())}] ${msg}`);
  }

  /** Runs one numbered step and logs how long it took; an async step (a promise) once it has settled. */
  function step<T>(title: string, fn: () => T): T {
    const k = ++n;
    log(`▶ [${k}/${total}] ${title}`);
    const start = performance.now();
    const done = () => log(`✔ [${k}/${total}] ${title} (${fmt(performance.now() - start)})`);
    const result = fn();
    if (result instanceof Promise) return result.then((v: unknown) => (done(), v)) as T;
    done();
    return result;
  }

  return { log, step, elapsed };
}

/**
 * The default browser, through the platform's opener; a failure only means opening the file by hand. Waits for the
 * opener to hand the file over (it exits at once), up to a few seconds: exiting first can kill it on the way, e.g.
 * under tsx (`pnpm dev`), where the browser then never opens.
 */
export function openInBrowser(target: string): Promise<void> {
  const [cmd, args] =
    process.platform === 'win32' ? ['explorer.exe', [target]] : process.platform === 'darwin' ? ['open', [target]] : ['xdg-open', [target]];
  const failed = () => console.log(`Couldn't open the browser: open ${target} yourself.`);
  return new Promise((done) => {
    try {
      const child = spawn(cmd, args, { detached: true, stdio: 'ignore' });
      const timer = setTimeout(() => (child.unref(), done()), 5000);
      child.on('exit', () => (clearTimeout(timer), done()));
      child.on('error', () => (clearTimeout(timer), failed(), done()));
    } catch {
      failed();
      done();
    }
  });
}
