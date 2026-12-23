import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export interface ProbeTarget {
  host: string;
  port: number;
}

export interface ReadinessProbeOptions {
  targets: ProbeTarget[];
  connectionType?: string;
  timeoutMs?: number;
  intervalMs?: number;
  shouldCancel?: () => boolean;
}

function probeHttpEndpoint(
  protocol: 'http' | 'https',
  host: string,
  port: number,
  timeoutMs = 3000
): Promise<boolean> {
  return new Promise((resolve) => {
    const mod = protocol === 'https' ? https : http;
    const req = mod.request(
      {
        hostname: host,
        port,
        path: '/',
        method: 'GET',
        timeout: timeoutMs,
        ...(protocol === 'https' ? { rejectUnauthorized: false } : {}),
      },
      (res) => {
        res.resume();
        const code = res.statusCode ?? 0;
        // Any non-5xx HTTP response (or 501) proves the web server inside the guest has booted
        resolve((code >= 100 && code < 500) || code === 501);
      }
    );

    req.on('timeout', () => {
      req.destroy();
      resolve(false);
    });
    req.on('error', () => {
      resolve(false);
    });
    req.end();
  });
}

function probeTcpSocket(
  host: string,
  port: number,
  requireSshBanner: boolean,
  timeoutMs = 3000
): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (ok: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };

    const socket = net.createConnection({ host, port });
    socket.setTimeout(timeoutMs);

    if (!requireSshBanner) {
      socket.on('connect', () => done(true));
    } else {
      let bannerTimer: NodeJS.Timeout | null = null;
      socket.on('connect', () => {
        bannerTimer = setTimeout(() => done(true), 1200);
      });
      socket.on('data', (chunk) => {
        if (bannerTimer) clearTimeout(bannerTimer);
        const text = chunk.toString('utf8');
        done(text.startsWith('SSH-') || text.length > 0);
      });
    }

    socket.on('timeout', () => done(false));
    socket.on('error', () => done(false));
  });
}

async function probeSingleTarget(target: ProbeTarget, mode: string): Promise<boolean> {
  if (mode === 'HTTP') {
    const httpOk = await probeHttpEndpoint('http', target.host, target.port);
    if (httpOk) return true;
    if (target.port === 443 || target.port === 8443) {
      return probeHttpEndpoint('https', target.host, target.port);
    }
    return false;
  }

  return probeTcpSocket(target.host, target.port, mode === 'SSH');
}

/**
 * Polls target host/port pairs until the guest application is actively listening
 * (or until timeoutMs / cancellation). Never throws on timeout so long clones aren't wasted.
 */
export async function waitForServiceReady(opts: ReadinessProbeOptions): Promise<boolean> {
  const targets = opts.targets
    .map((t) => ({ host: t.host.trim(), port: t.port }))
    .filter((t) => Boolean(t.host) && t.port > 0);

  if (targets.length === 0) {
    return false;
  }

  const mode = (opts.connectionType || 'HTTP').toUpperCase();
  const timeoutMs = opts.timeoutMs ?? 90_000;
  const intervalMs = opts.intervalMs ?? 2_000;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    if (opts.shouldCancel?.()) {
      throw new Error('Provisioning cancelled by user/admin');
    }

    for (const target of targets) {
      const ok = await probeSingleTarget(target, mode);
      if (ok) {
        return true;
      }
    }

    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    await new Promise((r) => setTimeout(r, Math.min(intervalMs, remaining)));
  }

  return false;
}
