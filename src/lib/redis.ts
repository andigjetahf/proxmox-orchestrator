import { randomUUID } from 'node:crypto';
import Redis from 'ioredis';

const KEY_PREFIX = 'orch:';
const JOB_TTL_SECONDS = 4 * 60 * 60;
const RESERVED_VMID_HASH = `${KEY_PREFIX}reserved_vmids`;
const ALLOC_LOCK_KEY = `${KEY_PREFIX}lock:vmid-alloc`;
const RELEASE_LOCK_LUA = `
if redis.call("get", KEYS[1]) == ARGV[1] then
  return redis.call("del", KEYS[1])
end
return 0
`;

export const PROCESS_BOOT_ID = randomUUID();

let redisClient: Redis | null = null;
let lastErrorLogAt = 0;

function logRedisErrorThrottled(err: unknown): void {
  const now = Date.now();
  if (now - lastErrorLogAt < 30_000) return;
  lastErrorLogAt = now;
  const msg = err instanceof Error ? err.message : String(err);
  console.warn(`[Redis:orch] Unavailable (${msg}) — using in-memory orchestrator state.`);
}

export function getRedisClient(): Redis | null {
  const redisUrl = process.env.REDIS_URL?.trim() || '';
  if (!redisUrl || process.env.NODE_ENV === 'test') {
    return null;
  }
  if (!redisClient) {
    redisClient = new Redis(redisUrl, {
      connectTimeout: 2500,
      commandTimeout: 2000,
      maxRetriesPerRequest: 1,
      enableOfflineQueue: false,
      enableReadyCheck: true,
      retryStrategy: (times: number) => Math.min(times * 500, 10_000),
    });
    redisClient.on('ready', () => {
      console.log('[Redis:orch] Connected to CT 130 Redis Broker.');
    });
    redisClient.on('error', logRedisErrorThrottled);
  }
  return redisClient;
}

function getReadyRedis(): Redis | null {
  const client = getRedisClient();
  return client && client.status === 'ready' ? client : null;
}

/**
 * Acquires a Redis SET PX NX lock (with Lua token-checked release) alongside the in-process mutex
 * to serialize VMID allocation across orchestrator restarts/workers; falls back to memory if Redis is offline.
 */
export async function acquireDistributedAllocationLock(ttlMs = 20_000): Promise<() => Promise<void>> {
  const redis = getReadyRedis();
  if (!redis) {
    return async () => {};
  }

  const token = randomUUID();
  const safeTtl = Math.max(2000, Math.floor(ttlMs));
  const waitUntil = Date.now() + 12_000;

  while (Date.now() < waitUntil) {
    try {
      const res = await redis.set(ALLOC_LOCK_KEY, token, 'PX', safeTtl, 'NX');
      if (res === 'OK') {
        return async () => {
          const cur = getReadyRedis();
          if (cur) {
            await cur.eval(RELEASE_LOCK_LUA, 1, ALLOC_LOCK_KEY, token).catch(() => null);
          }
        };
      }
      await new Promise((r) => setTimeout(r, 100));
    } catch (err) {
      logRedisErrorThrottled(err);
      return async () => {};
    }
  }

  console.warn('[Redis:orch] Timed out waiting for allocation lock; proceeding with local mutex.');
  return async () => {};
}

export async function reserveVmIdInStore(
  localSet: Set<number>,
  vmid: number,
  ttlMs = 90 * 60_000
): Promise<void> {
  localSet.add(vmid);
  const redis = getReadyRedis();
  if (!redis) return;
  try {
    const expiresAtMs = Date.now() + ttlMs;
    await redis.hset(RESERVED_VMID_HASH, String(vmid), String(expiresAtMs));
    await redis.expire(RESERVED_VMID_HASH, Math.ceil(ttlMs / 1000) + 1800);
  } catch (err) {
    logRedisErrorThrottled(err);
  }
}

export async function releaseVmIdInStore(localSet: Set<number>, vmid: number): Promise<void> {
  localSet.delete(vmid);
  const redis = getReadyRedis();
  if (!redis) return;
  try {
    await redis.hdel(RESERVED_VMID_HASH, String(vmid));
  } catch (err) {
    logRedisErrorThrottled(err);
  }
}

export async function getAllReservedVmIds(localSet: Set<number>): Promise<Set<number>> {
  const combined = new Set<number>(localSet);
  const redis = getReadyRedis();
  if (!redis) return combined;

  try {
    const all = await redis.hgetall(RESERVED_VMID_HASH);
    const now = Date.now();
    const expiredFields: string[] = [];

    for (const [vmidStr, expStr] of Object.entries(all)) {
      const id = Number(vmidStr);
      const exp = Number(expStr);
      if (!Number.isInteger(id) || Number.isNaN(exp) || exp <= now) {
        expiredFields.push(vmidStr);
      } else {
        combined.add(id);
      }
    }

    if (expiredFields.length > 0) {
      await redis.hdel(RESERVED_VMID_HASH, ...expiredFields).catch(() => null);
    }
  } catch (err) {
    logRedisErrorThrottled(err);
  }

  return combined;
}

export async function saveProvisionJobToRedis<T extends { jobId: string }>(job: T): Promise<void> {
  const redis = getReadyRedis();
  if (!redis) return;
  try {
    const payload = JSON.stringify({ ...job, bootId: PROCESS_BOOT_ID });
    await redis.set(`${KEY_PREFIX}job:${job.jobId}`, payload, 'EX', JOB_TTL_SECONDS);
  } catch (err) {
    logRedisErrorThrottled(err);
  }
}

export async function loadProvisionJobFromRedis<
  T extends { jobId: string; status: string; vmid?: number; bootId?: string }
>(jobId: string): Promise<T | null> {
  const redis = getReadyRedis();
  if (!redis) return null;
  try {
    const raw = await redis.get(`${KEY_PREFIX}job:${jobId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as T;
    // If CT 131 restarted while job was still PROVISIONING, drop stale state so CT 118 reconciles directly with Proxmox
    if (parsed.status === 'PROVISIONING' && parsed.bootId && parsed.bootId !== PROCESS_BOOT_ID) {
      await redis.del(`${KEY_PREFIX}job:${jobId}`).catch(() => null);
      if (parsed.vmid !== undefined) {
        await redis.hdel(RESERVED_VMID_HASH, String(parsed.vmid)).catch(() => null);
      }
      return null;
    }
    return parsed;
  } catch (err) {
    logRedisErrorThrottled(err);
    return null;
  }
}

export async function markJobCancelledInRedis(jobId: string): Promise<void> {
  const redis = getReadyRedis();
  if (!redis) return;
  try {
    await redis.set(`${KEY_PREFIX}cancel:${jobId}`, '1', 'EX', JOB_TTL_SECONDS);
  } catch (err) {
    logRedisErrorThrottled(err);
  }
}

export async function isJobCancelledInRedis(jobId: string): Promise<boolean> {
  const redis = getReadyRedis();
  if (!redis) return false;
  try {
    const val = await redis.get(`${KEY_PREFIX}cancel:${jobId}`);
    return val === '1';
  } catch (err) {
    logRedisErrorThrottled(err);
    return false;
  }
}

export async function disconnectRedis(): Promise<void> {
  if (!redisClient) return;
  const client = redisClient;
  redisClient = null;
  try {
    await client.quit();
  } catch {
    client.disconnect();
  }
}
