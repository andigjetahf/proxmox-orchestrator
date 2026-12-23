import express, { NextFunction, Request, Response } from 'express';
import dotenv from 'dotenv';
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'crypto';
import { ProxmoxService, ProvisionResult } from './proxmox.service';
import {
  acquireDistributedAllocationLock,
  disconnectRedis,
  getAllReservedVmIds,
  getRedisClient,
  isJobCancelledInRedis,
  loadProvisionJobFromRedis,
  markJobCancelledInRedis,
  releaseVmIdInStore,
  reserveVmIdInStore,
  saveProvisionJobToRedis,
} from './lib/redis';

dotenv.config();

const app = express();
const PORT = parseInt(process.env.PORT || '5050', 10);
const ORCHESTRATOR_SECRET = process.env.PROXMOX_ORCHESTRATOR_SECRET?.trim() || '';
const MIN_STUDENT_VMID = Math.max(100, parseInt(process.env.PROXMOX_MIN_STUDENT_VMID || '300', 10));
const MAX_VMID = 999999;
const VALID_NODE_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/;

if (!ORCHESTRATOR_SECRET) {
  console.warn(
    '[SECURITY_AUDIT] PROXMOX_ORCHESTRATOR_SECRET is not set — all /api/* requests will be rejected until configured.'
  );
}

app.use(express.json({ limit: '1mb' }));

function constantTimeSecretMatch(provided: string, expected: string): boolean {
  const hashA = createHash('sha256').update(provided, 'utf8').digest();
  const hashB = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(hashA, hashB);
}

function isValidNodeName(node: unknown): boolean {
  if (typeof node !== 'string') return false;
  return VALID_NODE_RE.test(node.trim());
}

function parseVmid(raw: unknown, minVmid = MIN_STUDENT_VMID): number | null {
  const num = Number(raw);
  if (!Number.isInteger(num) || num < minVmid || num > MAX_VMID) {
    return null;
  }
  return num;
}

app.use('/api', (req: Request, res: Response, next: NextFunction) => {
  if (!ORCHESTRATOR_SECRET) {
    res.status(503).json({ error: 'Proxmox orchestrator internal secret is not configured' });
    return;
  }

  const headerVal = req.headers['x-internal-secret'];
  const provided = typeof headerVal === 'string' ? headerVal.trim() : '';

  if (!provided) {
    console.warn(
      `[SECURITY_AUDIT] ${JSON.stringify({
        timestamp: new Date().toISOString(),
        service: 'proxmox-orchestrator',
        event: 'PROXMOX_ORCH_MISSING_SECRET',
        path: req.originalUrl,
        method: req.method,
        ip: req.ip,
      })}`
    );
    res.status(401).json({ error: 'Missing internal authentication secret' });
    return;
  }

  if (!constantTimeSecretMatch(provided, ORCHESTRATOR_SECRET)) {
    console.warn(
      `[SECURITY_AUDIT] ${JSON.stringify({
        timestamp: new Date().toISOString(),
        service: 'proxmox-orchestrator',
        event: 'PROXMOX_ORCH_INVALID_SECRET',
        path: req.originalUrl,
        method: req.method,
        ip: req.ip,
      })}`
    );
    res.status(403).json({ error: 'Invalid internal authentication secret' });
    return;
  }

  next();
});

const proxmox = new ProxmoxService({
  baseUrl: process.env.PROXMOX_API_URL || 'https://192.168.200.201:8006/api2/json',
  tokenId: process.env.PROXMOX_TOKEN_ID,
  tokenSecret: process.env.PROXMOX_TOKEN_SECRET,
  username: process.env.PROXMOX_USERNAME,
  password: process.env.PROXMOX_PASSWORD,
  defaultNode: process.env.PROXMOX_DEFAULT_NODE || 'pms1',
  defaultStorage: process.env.PROXMOX_DEFAULT_STORAGE || 'TrueNas',
  defaultBridge: process.env.PROXMOX_DEFAULT_BRIDGE || 'vmbr0',
  tlsRejectUnauthorized:
    (process.env.PROXMOX_TLS_REJECT_UNAUTHORIZED || 'true').trim().toLowerCase() !== 'false',
  caCertPath: process.env.PROXMOX_CA_CERT_PATH,
});

const ctfDomain = process.env.CTF_DOMAIN || 'ctf.local';
const defaultStoragePool = process.env.PROXMOX_DEFAULT_STORAGE || 'TrueNas';
const defaultNodeName = process.env.PROXMOX_DEFAULT_NODE || 'pms1';

// Kthen 403 Forbidden kur assertManagedGuest refuzon një VMID jashtë kontrollit të platformës.
function resolveGuestErrorStatus(message: string, defaultStatus = 500): number {
  if (message.includes('Refuzohet operacioni mbi VMID')) {
    return 403;
  }
  if (message.includes('vetëm për QEMU VM')) {
    return 400;
  }
  return defaultStatus;
}

interface ProvisionJob {
  jobId: string;
  status: 'PROVISIONING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
  stage: string;
  runtimeType: string;
  vmid: number;
  proxmoxNode: string;
  containerId: string;
  containerName: string;
  subdomain: string;
  internalPort: number;
  cancelled: boolean;
  bootId?: string;
  createdAt: number;
  updatedAt: number;
  error?: string;
  result?: {
    success: boolean;
    runtimeType: string;
    vmid: number;
    proxmoxNode: string;
    ipAddress: string | null;
    hostUrl: string;
    connectionUrl: string;
    containerId: string;
    containerName: string;
    subdomain: string;
    internalPort: number;
    haEnabled: boolean;
    haError?: string | null;
  };
}

const provisionJobs = new Map<string, ProvisionJob>();
const reservedVmIds = new Set<number>();
let allocationMutex: Promise<void> = Promise.resolve();

async function withAllocationLock<T>(fn: () => Promise<T>): Promise<T> {
  const prev = allocationMutex;
  let release!: () => void;
  allocationMutex = new Promise<void>((resolve) => {
    release = resolve;
  });
  await prev;
  const releaseRedisLock = await acquireDistributedAllocationLock(20_000);
  try {
    return await fn();
  } finally {
    await releaseRedisLock().catch(() => null);
    release();
  }
}

setInterval(() => {
  const cutoff = Date.now() - 4 * 60 * 60 * 1000;
  for (const [id, job] of provisionJobs.entries()) {
    if (job.status !== 'PROVISIONING' && job.updatedAt < cutoff) {
      provisionJobs.delete(id);
    }
  }
}, 15 * 60 * 1000).unref();

function buildConnectionEndpoints(params: {
  connectionType?: string;
  ipAddress?: string;
  internalPort: number;
  subdomain: string;
  targetNode: string;
}): { hostUrl: string; connectionUrl: string } {
  const { connectionType, ipAddress, internalPort, subdomain, targetNode } = params;
  const targetHost = ipAddress || `${targetNode}.${ctfDomain}`;
  const mode = (connectionType || 'HTTP').toUpperCase();

  if (mode === 'SSH') {
    const sshCmd =
      internalPort && internalPort !== 22
        ? `ssh student@${targetHost} -p ${internalPort}`
        : `ssh student@${targetHost}`;
    return {
      hostUrl: `ssh://${targetHost}:${internalPort || 22}`,
      connectionUrl: sshCmd,
    };
  }

  if (mode === 'TCP') {
    return {
      hostUrl: `tcp://${targetHost}:${internalPort}`,
      connectionUrl: `nc ${targetHost} ${internalPort}`,
    };
  }

  const webUrl = ipAddress
    ? `http://${ipAddress}:${internalPort}`
    : `http://${subdomain}.${ctfDomain}`;
  return {
    hostUrl: webUrl,
    connectionUrl: webUrl,
  };
}

function buildSubdomainAndName(username: string | undefined, challenge: any) {
  const randomSuffix = randomBytes(3).toString('hex');
  const slugPart = String(challenge?.slug || challenge?.id || 'lab').slice(0, 12);
  const rawSubdomain = `${username || 'user'}-${slugPart}-${randomSuffix}`
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 58);
  const containerName = `ctf-${rawSubdomain || 'lab'}`;
  return { rawSubdomain: rawSubdomain || 'lab', containerName };
}

function formatProxmoxProvisionPayload(
  runtimeType: string,
  result: ProvisionResult,
  challenge: any,
  rawSubdomain: string,
  containerName: string
) {
  const defaultPort = runtimeType === 'PROXMOX_VM' ? 80 : 3000;
  const internalPort =
    challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : defaultPort);
  const { hostUrl, connectionUrl } = buildConnectionEndpoints({
    connectionType: challenge.connectionType,
    ipAddress: result.ipAddress,
    internalPort,
    subdomain: rawSubdomain,
    targetNode: result.node,
  });

  const prefix = runtimeType === 'PROXMOX_VM' ? 'vm' : 'ct';
  return {
    success: true,
    runtimeType,
    vmid: result.vmid,
    proxmoxNode: result.node,
    ipAddress: result.ipAddress || null,
    hostUrl,
    connectionUrl,
    containerId: `${prefix}-${result.node}-${result.vmid}`,
    containerName,
    subdomain: rawSubdomain,
    internalPort,
    haEnabled: Boolean(result.haEnabled),
    haError: result.haError ?? null,
  };
}

function serializeJob(job: ProvisionJob) {
  const { cancelled: _cancelled, bootId: _bootId, ...publicJob } = job;
  return publicJob;
}

app.get('/health', async (_req: Request, res: Response) => {
  const diag = await proxmox.getDiagnosticStatus();
  res.status(200).json({
    status: 'ok',
    service: 'proxmox-orchestrator',
    proxmoxConnected: diag.connected,
    activeJobs: Array.from(provisionJobs.values()).filter((j) => j.status === 'PROVISIONING').length,
  });
});

app.get('/api/diagnostic', async (_req: Request, res: Response) => {
  const diag = await proxmox.getDiagnosticStatus();
  res.status(diag.connected ? 200 : 502).json(diag);
});

app.get('/api/nodes', async (_req: Request, res: Response) => {
  try {
    const nodes = await proxmox.getClusterNodes(true);
    res.status(200).json(nodes);
  } catch (err: any) {
    res.status(502).json({ error: 'Failed to fetch cluster nodes from Proxmox', details: err?.message });
  }
});

app.get('/api/nodes/metrics', async (_req: Request, res: Response) => {
  try {
    const metrics = await proxmox.getClusterNodeMetrics();
    res.status(200).json(metrics);
  } catch (err: any) {
    res.status(502).json({
      error: 'Failed to fetch live Proxmox cluster metrics',
      details: err?.message,
    });
  }
});

app.get('/api/templates', async (_req: Request, res: Response) => {
  try {
    const templates = await proxmox.getTemplates();
    res.status(200).json(templates);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch Proxmox templates', details: err?.message });
  }
});

app.get('/api/storages', async (_req: Request, res: Response) => {
  try {
    const storages = await proxmox.getStorages();
    res.status(200).json(storages);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch Proxmox storages', details: err?.message });
  }
});

app.post('/api/provision/async', async (req: Request, res: Response) => {
  let reservedVmidForCleanup: number | null = null;
  try {
    const { username, challenge, envVars } = req.body;
    if (!challenge || typeof challenge !== 'object') {
      res.status(400).json({ error: 'Missing challenge specification' });
      return;
    }

    const runtimeType = challenge.runtimeType || 'PROXMOX_CT';
    if (runtimeType !== 'PROXMOX_CT' && runtimeType !== 'PROXMOX_VM') {
      res.status(400).json({ error: 'proxmox-orchestrator handles only PROXMOX_CT or PROXMOX_VM' });
      return;
    }

    const requestedNode = String(challenge.proxmoxNode || defaultNodeName).trim();
    if (!isValidNodeName(requestedNode)) {
      res.status(400).json({ error: 'Invalid proxmoxNode name' });
      return;
    }

    if (challenge.templateNode && !isValidNodeName(String(challenge.templateNode))) {
      res.status(400).json({ error: 'Invalid templateNode name' });
      return;
    }

    const templateId = challenge.templateId ? parseVmid(challenge.templateId, 100) : 101;
    if (!templateId) {
      res.status(400).json({ error: 'Invalid templateId' });
      return;
    }

    const expectedType = runtimeType === 'PROXMOX_VM' ? 'qemu' : 'lxc';

    const prep = await withAllocationLock(async () => {
      const activeReserved = await getAllReservedVmIds(reservedVmIds);
      const target = await proxmox.prepareProvisionTarget(
        requestedNode,
        templateId,
        expectedType,
        activeReserved
      );
      await reserveVmIdInStore(reservedVmIds, target.vmid);
      return target;
    });
    reservedVmidForCleanup = prep.vmid;

    const { rawSubdomain, containerName } = buildSubdomainAndName(username, challenge);
    const defaultPort = runtimeType === 'PROXMOX_VM' ? 80 : 3000;
    const internalPort =
      challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : defaultPort);
    const prefix = expectedType === 'qemu' ? 'vm' : 'ct';
    const jobId = randomUUID();

    const job: ProvisionJob = {
      jobId,
      status: 'PROVISIONING',
      stage: `1/6 Duke filluar klonimin e Template ${templateId} (${prep.sourceNode}) -> VMID ${prep.vmid} në ${prep.targetNode}...`,
      runtimeType,
      vmid: prep.vmid,
      proxmoxNode: prep.targetNode,
      containerId: `${prefix}-${prep.targetNode}-${prep.vmid}`,
      containerName,
      subdomain: rawSubdomain,
      internalPort,
      cancelled: false,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    provisionJobs.set(jobId, job);
    await saveProvisionJobToRedis(job);

    // Ownership transferred to background task
    reservedVmidForCleanup = null;

    (async () => {
      try {
        const specs = {
          cores: challenge.cpuCores || (expectedType === 'qemu' ? 2 : 1),
          memoryMB: challenge.ramMB || (expectedType === 'qemu' ? 2048 : 1024),
          diskGB: challenge.diskGB || (expectedType === 'qemu' ? 20 : 8),
          storagePool: challenge.storagePool || defaultStoragePool,
          sourceNode: challenge.templateNode || prep.sourceNode,
          enableHa: true,
          internalPort,
          connectionType: challenge.connectionType || 'HTTP',
          envVars: envVars && typeof envVars === 'object' ? envVars : undefined,
          onProgress: (stageMsg: string) => {
            job.stage = stageMsg;
            job.updatedAt = Date.now();
            void saveProvisionJobToRedis(job);
          },
        };

        const provResult =
          expectedType === 'qemu'
            ? await proxmox.provisionVm(
                prep.targetNode,
                templateId,
                containerName,
                specs,
                prep.vmid,
                () => job.cancelled
              )
            : await proxmox.provisionLxc(
                prep.targetNode,
                templateId,
                containerName,
                specs,
                prep.vmid,
                () => job.cancelled
              );

        if (job.cancelled || (await isJobCancelledInRedis(job.jobId))) {
          job.cancelled = true;
          if (expectedType === 'qemu') {
            await proxmox.destroyVm(provResult.node, provResult.vmid).catch(() => null);
          } else {
            await proxmox.destroyLxc(provResult.node, provResult.vmid).catch(() => null);
          }
          job.status = 'CANCELLED';
          job.updatedAt = Date.now();
          await saveProvisionJobToRedis(job);
          return;
        }

        const formatted = formatProxmoxProvisionPayload(
          runtimeType,
          provResult,
          challenge,
          rawSubdomain,
          containerName
        );
        job.proxmoxNode = formatted.proxmoxNode;
        job.containerId = formatted.containerId;
        job.internalPort = formatted.internalPort;
        job.result = formatted;
        job.status = 'COMPLETED';
        job.stage = formatted.haEnabled
          ? `6/6 Online! Makina VMID ${formatted.vmid} u startua dhe u aktivizua në HA.`
          : `6/6 Online! Makina VMID ${formatted.vmid} u startua.`;
        job.updatedAt = Date.now();
        await saveProvisionJobToRedis(job);
      } catch (err: any) {
        const detail =
          err?.response?.data?.errors
            ? JSON.stringify(err.response.data.errors)
            : err?.response?.data || err?.message || String(err);

        if (job.cancelled) {
          job.status = 'CANCELLED';
        } else {
          job.status = 'FAILED';
          job.error = typeof detail === 'string' ? detail : JSON.stringify(detail);
        }
        job.updatedAt = Date.now();
        await saveProvisionJobToRedis(job);
        console.error(`[ProxmoxOrch] Async job ${jobId} failed/cancelled:`, job.error || 'cancelled');

        try {
          const exists = await proxmox.findGuestLocation(prep.vmid);
          if (exists) {
            if (exists.type === 'qemu') {
              await proxmox.destroyVm(exists.node, prep.vmid);
            } else {
              await proxmox.destroyLxc(exists.node, prep.vmid);
            }
          }
        } catch {
          // ignore cleanup failure
        }
      } finally {
        await releaseVmIdInStore(reservedVmIds, prep.vmid);
      }
    })();

    res.status(202).json({
      accepted: true,
      jobId: job.jobId,
      status: job.status,
      stage: job.stage,
      runtimeType: job.runtimeType,
      vmid: job.vmid,
      proxmoxNode: job.proxmoxNode,
      containerId: job.containerId,
      containerName: job.containerName,
      subdomain: job.subdomain,
      internalPort: job.internalPort,
    });
  } catch (err: any) {
    if (reservedVmidForCleanup !== null) {
      await releaseVmIdInStore(reservedVmIds, reservedVmidForCleanup);
    }
    const rawDetail =
      err?.response?.data?.errors
        ? JSON.stringify(err.response.data.errors)
        : err?.response?.data || err?.message || String(err);
    console.error('[ProxmoxOrch] Async provision init error:', rawDetail);
    res.status(500).json({
      error: 'Failed to initiate Proxmox provisioning',
      details: typeof rawDetail === 'string' ? rawDetail : JSON.stringify(rawDetail),
    });
  }
});

app.get('/api/provision/jobs/:jobId', async (req: Request, res: Response) => {
  const job =
    provisionJobs.get(req.params.jobId) ??
    (await loadProvisionJobFromRedis<ProvisionJob>(req.params.jobId));
  if (!job) {
    res.status(404).json({ error: 'Provisioning job not found' });
    return;
  }
  res.status(200).json(serializeJob(job));
});

app.post('/api/provision/cancel/:jobId', async (req: Request, res: Response) => {
  const job =
    provisionJobs.get(req.params.jobId) ??
    (await loadProvisionJobFromRedis<ProvisionJob>(req.params.jobId));
  if (!job) {
    await markJobCancelledInRedis(req.params.jobId);
    res.status(404).json({ error: 'Provisioning job not found' });
    return;
  }
  job.cancelled = true;
  job.stage = 'Duke anuluar krijimin e makinës...';
  job.updatedAt = Date.now();
  await markJobCancelledInRedis(job.jobId);
  await saveProvisionJobToRedis(job);
  res.status(200).json({ success: true, jobId: job.jobId });
});

app.get('/api/guests/:vmid/status', async (req: Request, res: Response) => {
  try {
    const vmid = parseVmid(req.params.vmid, 100);
    if (!vmid) {
      res.status(400).json({ error: 'Invalid VMID' });
      return;
    }
    const state = await proxmox.inspectGuestRuntimeState(vmid);
    res.status(200).json(state);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to inspect guest status', details: err?.message });
  }
});

app.post('/api/guests/:vmid/ensure-start-ha', async (req: Request, res: Response) => {
  try {
    const vmid = parseVmid(req.params.vmid, MIN_STUDENT_VMID);
    if (!vmid) {
      res.status(400).json({ error: `Invalid student VMID (must be >= ${MIN_STUDENT_VMID})` });
      return;
    }
    const loc = await proxmox.findGuestLocation(vmid);
    if (!loc) {
      res.status(404).json({ error: `VMID ${vmid} not found in cluster` });
      return;
    }
    // Siguri: lejo nisjen/HA vetëm për makina të menaxhuara nga platforma (ctf- ose tag ctf-managed).
    proxmox.assertManagedGuest(loc, vmid);
    await proxmox.ensureGuestStarted(loc.node, vmid, loc.type);
    const ha = await proxmox.ensureHaResource(vmid, loc.type, 'started');
    const ipAddress =
      loc.type === 'qemu'
        ? await proxmox.pollVmIp(loc.node, vmid, 12)
        : await proxmox.pollLxcIp(loc.node, vmid, 12, 1500);

    res.status(200).json({
      success: true,
      vmid,
      node: loc.node,
      type: loc.type,
      status: 'running',
      ipAddress: ipAddress || null,
      haEnabled: ha.haEnabled,
      haError: ha.haError ?? null,
    });
  } catch (err: any) {
    const msg = String(err?.message || '');
    res.status(resolveGuestErrorStatus(msg)).json({ error: 'Failed to start/HA guest', details: msg });
  }
});

app.post('/api/provision', async (req: Request, res: Response) => {
  try {
    const { username, challenge, envVars } = req.body;
    if (!challenge || typeof challenge !== 'object') {
      res.status(400).json({ error: 'Missing challenge specification' });
      return;
    }

    const runtimeType = challenge.runtimeType || 'PROXMOX_CT';
    if (runtimeType !== 'PROXMOX_CT' && runtimeType !== 'PROXMOX_VM') {
      res.status(400).json({ error: 'proxmox-orchestrator handles only PROXMOX_CT or PROXMOX_VM' });
      return;
    }

    const targetNode = String(challenge.proxmoxNode || defaultNodeName).trim();
    if (!isValidNodeName(targetNode)) {
      res.status(400).json({ error: 'Invalid proxmoxNode name' });
      return;
    }
    if (challenge.templateNode && !isValidNodeName(String(challenge.templateNode))) {
      res.status(400).json({ error: 'Invalid templateNode name' });
      return;
    }

    const templateId = challenge.templateId ? parseVmid(challenge.templateId, 100) : 101;
    if (!templateId) {
      res.status(400).json({ error: 'Invalid templateId' });
      return;
    }

    const expectedType = runtimeType === 'PROXMOX_VM' ? 'qemu' : 'lxc';
    const { rawSubdomain, containerName } = buildSubdomainAndName(username, challenge);
    const safeEnv = envVars && typeof envVars === 'object' ? envVars : undefined;

    // Përdorim withAllocationLock (njësoj si rruga async) për të eliminuar përplasjet e VMID-ve.
    const prep = await withAllocationLock(async () => {
      const activeReserved = await getAllReservedVmIds(reservedVmIds);
      const target = await proxmox.prepareProvisionTarget(
        targetNode,
        templateId,
        expectedType,
        activeReserved
      );
      await reserveVmIdInStore(reservedVmIds, target.vmid);
      return target;
    });

    try {
      if (runtimeType === 'PROXMOX_CT') {
        const internalPort =
          challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : 3000);
        const result = await proxmox.provisionLxc(
          prep.targetNode,
          templateId,
          containerName,
          {
            cores: challenge.cpuCores || 1,
            memoryMB: challenge.ramMB || 1024,
            diskGB: challenge.diskGB || 8,
            storagePool: challenge.storagePool || defaultStoragePool,
            sourceNode: prep.sourceNode,
            enableHa: true,
            internalPort,
            connectionType: challenge.connectionType || 'HTTP',
            envVars: safeEnv,
          },
          prep.vmid
        );

        res
          .status(200)
          .json(formatProxmoxProvisionPayload('PROXMOX_CT', result, challenge, rawSubdomain, containerName));
        return;
      }

      const internalPort =
        challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : 80);
      const result = await proxmox.provisionVm(
        prep.targetNode,
        templateId,
        containerName,
        {
          cores: challenge.cpuCores || 2,
          memoryMB: challenge.ramMB || 2048,
          diskGB: challenge.diskGB || 20,
          storagePool: challenge.storagePool || defaultStoragePool,
          sourceNode: prep.sourceNode,
          enableHa: true,
          internalPort,
          connectionType: challenge.connectionType || 'HTTP',
          envVars: safeEnv,
        },
        prep.vmid
      );

      res
        .status(200)
        .json(formatProxmoxProvisionPayload('PROXMOX_VM', result, challenge, rawSubdomain, containerName));
    } finally {
      await releaseVmIdInStore(reservedVmIds, prep.vmid);
    }
  } catch (err: any) {
    const rawDetail =
      err?.response?.data?.errors
        ? JSON.stringify(err.response.data.errors)
        : err?.response?.data || err?.message || String(err);
    console.error('[ProxmoxOrch] Sync provision error:', rawDetail);
    res.status(500).json({
      error: 'Provisioning failed on Proxmox Orchestrator',
      details: typeof rawDetail === 'string' ? rawDetail : JSON.stringify(rawDetail),
    });
  }
});

app.post('/api/deprovision', async (req: Request, res: Response) => {
  try {
    const { vmid, proxmoxNode, runtimeType, containerId, containerName } = req.body || {};
    const parsedVmid = parseVmid(vmid, MIN_STUDENT_VMID);
    if (!parsedVmid) {
      res.status(400).json({
        error: `Refusing deprovision without valid student VMID (>= ${MIN_STUDENT_VMID})`,
      });
      return;
    }

    const resolvedNode = proxmoxNode && isValidNodeName(String(proxmoxNode))
      ? String(proxmoxNode).trim()
      : defaultNodeName;

    for (const job of provisionJobs.values()) {
      if (
        job.status === 'PROVISIONING' &&
        (job.vmid === parsedVmid || (containerName && job.containerName === containerName))
      ) {
        job.cancelled = true;
        void markJobCancelledInRedis(job.jobId);
        void saveProvisionJobToRedis(job);
      }
    }

    console.log(
      `[ProxmoxOrch] Deprovisioning VMID=${parsedVmid}, Node=${resolvedNode}, Type=${runtimeType}`
    );

    if (runtimeType === 'PROXMOX_VM' || String(containerId || '').startsWith('vm-')) {
      await proxmox.destroyVm(resolvedNode, parsedVmid);
    } else {
      await proxmox.destroyLxc(resolvedNode, parsedVmid);
    }
    await releaseVmIdInStore(reservedVmIds, parsedVmid);

    res.status(200).json({
      success: true,
      message: 'Proxmox instance removed from HA, stopped, and purged from disk',
    });
  } catch (err: any) {
    console.error('[ProxmoxOrch] Deprovision error:', err?.message || err);
    const msg = String(err?.message || '');
    res
      .status(resolveGuestErrorStatus(msg))
      .json({ error: 'Failed to deprovision Proxmox instance', details: msg });
  }
});

app.post('/api/guests/:vmid/exec', async (req: Request, res: Response) => {
  try {
    const vmid = parseVmid(req.params.vmid, MIN_STUDENT_VMID);
    const { command, timeoutMs } = req.body as { command?: string; timeoutMs?: number };
    if (!vmid || !command || !String(command).trim()) {
      res.status(400).json({ error: `Missing valid student vmid (>= ${MIN_STUDENT_VMID}) or command` });
      return;
    }
    const result = await proxmox.execVmCommand(
      vmid,
      String(command),
      typeof timeoutMs === 'number' ? Math.min(25000, Math.max(1000, timeoutMs)) : 12000
    );
    res.status(200).json(result);
  } catch (err: any) {
    const msg = err?.message || 'Failed to execute verification command in VM';
    const statusCode = resolveGuestErrorStatus(String(msg));
    res.status(statusCode).json({ error: msg, details: msg });
  }
});

const server = app.listen(PORT, () => {
  getRedisClient();
  console.log(`🚀 [CT 131 proxmox-orchestrator] Running on port ${PORT}`);
  proxmox
    .getDiagnosticStatus()
    .then((diag) => {
      if (diag.connected) {
        console.log(
          `✅ [CT 131] Proxmox VE connected (${diag.baseUrl}, auth=${diag.authMode}, nodes=[${diag.nodes.join(', ')}])`
        );
      } else {
        console.error(
          `❌ [CT 131] Proxmox VE NOT connected (${diag.baseUrl}, auth=${diag.authMode}): ${diag.error}`
        );
      }
    })
    .catch(() => null);
});

server.requestTimeout = 10 * 60 * 1000;
server.headersTimeout = 60 * 1000;

const shutdown = (signal: string): void => {
  console.log(`[CT 131] Received ${signal}. Shutting down gracefully...`);
  server.close(async () => {
    await disconnectRedis().catch(() => null);
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10_000).unref();
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
