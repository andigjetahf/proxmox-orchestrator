import axios, { AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import fs from 'fs';
import https from 'https';
import { waitForServiceReady } from './readiness';

export interface ProxmoxConfig {
  baseUrl: string; // e.g. https://192.168.200.201:8006/api2/json
  tokenId?: string; // e.g. ctf-orch@pve!orch (least-privilege recommended)
  tokenSecret?: string;
  username?: string;
  password?: string;
  defaultNode: string; // e.g. pms1
  defaultStorage: string; // e.g. TrueNas
  defaultBridge: string; // e.g. vmbr0
  tlsRejectUnauthorized?: boolean;
  caCertPath?: string;
}

const VALID_NODE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/;

function assertValidNodeName(node: string): string {
  const clean = String(node || '').trim();
  if (!VALID_NODE_NAME_RE.test(clean)) {
    throw new Error(`Invalid Proxmox node name: "${clean}"`);
  }
  return clean;
}

export interface HardwareSpecs {
  cores?: number;
  memoryMB?: number;
  diskGB?: number;
  swapMB?: number;
  storagePool?: string;
  sourceNode?: string | null;
  enableHa?: boolean;
  internalPort?: number;
  connectionType?: string;
  envVars?: Record<string, string>;
  onProgress?: (stage: string) => void;
}

export interface ProvisionResult {
  vmid: number;
  node: string;
  ipAddress?: string;
  status: string;
  hostname: string;
  haEnabled?: boolean;
  haError?: string | null;
}

export interface ProxmoxNodeMetrics {
  node: string;
  status: 'online' | 'offline' | string;
  cpuPercent: number;
  maxCpu: number;
  ramUsedMB: number;
  ramTotalMB: number;
  freeRamMB: number;
  diskUsedGB: number;
  diskTotalGB: number;
  freeDiskGB: number;
  activeGuests: number;
  uptime: number;
}

export interface GuestLocation {
  node: string;
  type: 'lxc' | 'qemu';
  name?: string;
  tags?: string[];
  status?: string;
  isTemplate: boolean;
}

interface RetriableAxiosConfig extends InternalAxiosRequestConfig {
  _retriedAuth?: boolean;
  _endpointAttempts?: number;
}

// Low-performance / NFS Proxmox cloning can take 25-45+ min; allow 60 min by default
const DEFAULT_LONG_TASK_TIMEOUT_MS = parseInt(
  process.env.PROXMOX_TASK_TIMEOUT_MS || String(60 * 60 * 1000),
  10
);
const DEFAULT_READINESS_TIMEOUT_MS = parseInt(
  process.env.PROXMOX_READINESS_TIMEOUT_MS || '90000',
  10
);

function cleanEnvValue(val?: string): string {
  if (!val) return '';
  return val.trim().replace(/^(['"])(.*)\1$/, '$2').trim();
}

function normalizeProxmoxBaseUrl(rawUrl: string): string {
  const cleaned = cleanEnvValue(rawUrl).replace(/\/+$/, '');
  if (!cleaned) return 'https://192.168.200.201:8006/api2/json';
  if (/\/api2\/json$/i.test(cleaned)) return cleaned;
  return `${cleaned}/api2/json`;
}

function parseDiskSizeGB(diskConfigStr?: string): number {
  if (!diskConfigStr) return 0;
  const match = String(diskConfigStr).match(/size=(\d+(?:\.\d+)?)([KMGTP]?)/i);
  if (!match) return 0;
  const value = parseFloat(match[1]);
  const unit = (match[2] || 'G').toUpperCase();
  if (unit === 'T') return value * 1024;
  if (unit === 'M') return value / 1024;
  if (unit === 'K') return value / (1024 * 1024);
  return value;
}

function extractProxmoxError(err: any): string {
  const status = err?.response?.status;
  const data = err?.response?.data;
  let detail = '';

  if (data) {
    if (typeof data === 'string') {
      detail = data.slice(0, 300);
    } else if (data.errors && typeof data.errors === 'object') {
      detail = Object.entries(data.errors)
        .map(([k, v]) => `${k}: ${v}`)
        .join('; ');
    } else if (data.message) {
      detail = String(data.message);
    }
  }

  const base = err?.message || String(err);
  if (status && detail) return `HTTP ${status} (${base}): ${detail}`;
  if (status) return `HTTP ${status} (${base})`;
  if (err?.code) return `${err.code}: ${base}`;
  return base;
}

function parseProxmoxApiUrls(primaryUrl: string, extraUrlsEnv?: string): string[] {
  const rawParts = `${primaryUrl || ''},${extraUrlsEnv || ''}`
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const normalized = rawParts.map((u) => normalizeProxmoxBaseUrl(u));
  if (normalized.length === 0) {
    normalized.push('https://192.168.200.201:8006/api2/json');
  }
  return Array.from(new Set(normalized));
}

export class ProxmoxService {
  private client: AxiosInstance;
  private config: ProxmoxConfig;
  private clusterEndpoints: string[] = [];
  private activeEndpointIdx = 0;
  private lastDiscoveryAt = 0;
  private httpsAgent: https.Agent;
  private ticket?: string;
  private csrfToken?: string;
  private ticketExpiresAt = 0;
  private ticketPromise: Promise<void> | null = null;
  private preferTicketAuth = false;
  private lastError: string | null = null;
  private lastSuccessAt: string | null = null;

  constructor(rawConfig: ProxmoxConfig) {
    const cleanedUsername = cleanEnvValue(rawConfig.username || '');
    const resolvedUsername = cleanedUsername
      ? cleanedUsername.includes('@')
        ? cleanedUsername
        : `${cleanedUsername}@pam`
      : '';

    const tlsRejectUnauthorized = rawConfig.tlsRejectUnauthorized !== false;
    const caCertPath = cleanEnvValue(rawConfig.caCertPath);
    let caCert: Buffer | undefined;
    if (caCertPath && fs.existsSync(caCertPath)) {
      caCert = fs.readFileSync(caCertPath);
    }

    this.clusterEndpoints = parseProxmoxApiUrls(rawConfig.baseUrl, process.env.PROXMOX_API_URLS);
    this.config = {
      baseUrl: this.clusterEndpoints[0],
      tokenId: cleanEnvValue(rawConfig.tokenId),
      tokenSecret: cleanEnvValue(rawConfig.tokenSecret),
      username: resolvedUsername,
      password: cleanEnvValue(rawConfig.password),
      defaultNode: cleanEnvValue(rawConfig.defaultNode) || 'pms1',
      defaultStorage: cleanEnvValue(rawConfig.defaultStorage) || 'TrueNas',
      defaultBridge: cleanEnvValue(rawConfig.defaultBridge) || 'vmbr0',
      tlsRejectUnauthorized,
      caCertPath,
    };

    if (!tlsRejectUnauthorized) {
      console.warn(
        '[SECURITY_AUDIT] PROXMOX_TLS_REJECT_UNAUTHORIZED=false — TLS certificate validation is disabled. Configure PROXMOX_CA_CERT_PATH in production.'
      );
    }

    this.httpsAgent = new https.Agent({
      rejectUnauthorized: tlsRejectUnauthorized,
      ...(caCert ? { ca: caCert } : {}),
    });

    this.client = axios.create({
      baseURL: this.config.baseUrl,
      timeout: 60000,
      httpsAgent: this.httpsAgent,
    });

    this.client.interceptors.request.use(async (req) => {
      const hasToken = Boolean(this.config.tokenId && this.config.tokenSecret);
      const hasPassword = Boolean(this.config.username && this.config.password);

      if (hasToken && !this.preferTicketAuth) {
        req.headers.set('Authorization', `PVEAPIToken=${this.config.tokenId}=${this.config.tokenSecret}`);
      } else if (hasPassword) {
        await this.ensureTicket();
        if (this.ticket) {
          req.headers.set('Cookie', `PVEAuthCookie=${this.ticket}`);
        }
        if (this.csrfToken && req.method && req.method.toLowerCase() !== 'get') {
          req.headers.set('CSRFPreventionToken', this.csrfToken);
        }
      }
      return req;
    });

    this.client.interceptors.response.use(
      (res) => {
        this.lastError = null;
        this.lastSuccessAt = new Date().toISOString();
        return res;
      },
      async (err) => {
        const originalReq = err?.config as RetriableAxiosConfig | undefined;
        const status = err?.response?.status;
        const isNetworkError =
          !err?.response ||
          ['ECONNREFUSED', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'ECONNRESET', 'ECONNABORTED'].includes(
            String(err?.code || '')
          );
        const attempts = originalReq?._endpointAttempts ?? 0;

        if (
          originalReq &&
          isNetworkError &&
          this.clusterEndpoints.length > 1 &&
          attempts < this.clusterEndpoints.length - 1
        ) {
          originalReq._endpointAttempts = attempts + 1;
          this.activeEndpointIdx = (this.activeEndpointIdx + 1) % this.clusterEndpoints.length;
          const nextBaseUrl = this.clusterEndpoints[this.activeEndpointIdx];
          this.config.baseUrl = nextBaseUrl;
          this.client.defaults.baseURL = nextBaseUrl;
          originalReq.baseURL = nextBaseUrl;
          this.ticket = undefined;
          this.csrfToken = undefined;
          this.ticketExpiresAt = 0;
          console.warn(`[ProxmoxService] Node API unreachable (${err?.code || err?.message}). Failing over to ${nextBaseUrl}...`);
          return this.client.request(originalReq);
        }

        const hasPassword = Boolean(this.config.username && this.config.password);
        const hasToken = Boolean(this.config.tokenId && this.config.tokenSecret);

        if (
          originalReq &&
          !originalReq._retriedAuth &&
          !String(originalReq.url || '').includes('/access/ticket') &&
          (status === 401 || status === 403) &&
          hasPassword
        ) {
          originalReq._retriedAuth = true;

          if (hasToken && !this.preferTicketAuth) {
            console.warn(
              `[ProxmoxService] API Token (${this.config.tokenId}) rejected with HTTP ${status}. Switching to Ticket auth (${this.config.username})...`
            );
            this.preferTicketAuth = true;
            this.ticket = undefined;
            this.csrfToken = undefined;
            this.ticketExpiresAt = 0;
            originalReq.headers.delete('Authorization');
            await this.ensureTicket();
            return this.client.request(originalReq);
          }

          if (status === 401) {
            console.warn('[ProxmoxService] Ticket expired/rejected (401). Re-authenticating...');
            this.ticket = undefined;
            this.csrfToken = undefined;
            this.ticketExpiresAt = 0;
            await this.ensureTicket();
            return this.client.request(originalReq);
          }
        }

        this.lastError = extractProxmoxError(err);
        return Promise.reject(err);
      }
    );
  }

  private hasTokenConfigured(): boolean {
    return Boolean(this.config.tokenId && this.config.tokenSecret);
  }

  private hasPasswordConfigured(): boolean {
    return Boolean(this.config.username && this.config.password);
  }

  public getAuthModeLabel(): string {
    if (this.hasTokenConfigured() && !this.preferTicketAuth) {
      return `token:${this.config.tokenId}`;
    }
    if (this.hasPasswordConfigured()) {
      return `ticket:${this.config.username}`;
    }
    return 'none';
  }

  private async ensureTicket(): Promise<void> {
    if (this.ticket && Date.now() < this.ticketExpiresAt) {
      return;
    }
    if (this.ticketPromise) {
      return this.ticketPromise;
    }

    this.ticketPromise = (async () => {
      try {
        if (!this.config.username || !this.config.password) {
          throw new Error('Missing PROXMOX_USERNAME or PROXMOX_PASSWORD in .env');
        }

        const params = new URLSearchParams();
        params.append('username', this.config.username);
        params.append('password', this.config.password);

        const res = await axios.post(`${this.config.baseUrl}/access/ticket`, params.toString(), {
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          timeout: 15000,
          httpsAgent: this.httpsAgent,
        });

        this.ticket = res.data?.data?.ticket;
        this.csrfToken = res.data?.data?.CSRFPreventionToken;
        if (!this.ticket) {
          throw new Error('Proxmox /access/ticket returned empty ticket');
        }
        this.ticketExpiresAt = Date.now() + 90 * 60 * 1000;
        console.log(`[ProxmoxService] Ticket authentication succeeded as ${this.config.username}`);
      } catch (err: any) {
        const msg = extractProxmoxError(err);
        this.lastError = `Ticket auth failed (${this.config.username}): ${msg}`;
        console.error(`[ProxmoxService] ${this.lastError}`);
        throw new Error(`Proxmox authentication failed (${this.config.username}): ${msg}`);
      } finally {
        this.ticketPromise = null;
      }
    })();

    return this.ticketPromise;
  }

  async getDiagnosticStatus(): Promise<{
    connected: boolean;
    baseUrl: string;
    authMode: string;
    tokenConfigured: boolean;
    passwordConfigured: boolean;
    nodes: string[];
    error: string | null;
    lastSuccessAt: string | null;
  }> {
    try {
      const nodes = await this.getClusterNodes(true);
      return {
        connected: true,
        baseUrl: this.config.baseUrl,
        authMode: this.getAuthModeLabel(),
        tokenConfigured: this.hasTokenConfigured(),
        passwordConfigured: this.hasPasswordConfigured(),
        nodes: nodes.map((n: any) => `${n.node}:${n.status}`),
        error: null,
        lastSuccessAt: this.lastSuccessAt,
      };
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      this.lastError = msg;
      return {
        connected: false,
        baseUrl: this.config.baseUrl,
        authMode: this.getAuthModeLabel(),
        tokenConfigured: this.hasTokenConfigured(),
        passwordConfigured: this.hasPasswordConfigured(),
        nodes: [],
        error: msg,
        lastSuccessAt: this.lastSuccessAt,
      };
    }
  }

  /**
   * Poll a Proxmox async task (UPID) up to timeoutMs (default 60 minutes for slow servers/storage).
   */
  async waitForTask(
    node: string,
    upid?: string,
    timeoutMs = DEFAULT_LONG_TASK_TIMEOUT_MS,
    shouldCancel?: () => boolean
  ): Promise<void> {
    if (!upid || typeof upid !== 'string' || !upid.startsWith('UPID:')) {
      await new Promise((r) => setTimeout(r, 3000));
      return;
    }

    const taskNode = upid.split(':')[1] || node;
    const encodedUpid = encodeURIComponent(upid);
    const deadline = Date.now() + timeoutMs;
    let consecutivePollErrors = 0;

    while (Date.now() < deadline) {
      if (shouldCancel?.()) {
        throw new Error('Provisioning cancelled by user/admin');
      }

      await new Promise((r) => setTimeout(r, 3000));

      try {
        const res = await this.client.get(`/nodes/${taskNode}/tasks/${encodedUpid}/status`);
        consecutivePollErrors = 0;
        const task = res.data?.data;
        if (task?.status === 'stopped') {
          if (task.exitstatus && task.exitstatus !== 'OK') {
            throw new Error(`Proxmox task failed on ${taskNode}: ${task.exitstatus}`);
          }
          return;
        }
      } catch (err: any) {
        if (err?.message?.startsWith('Proxmox task failed')) {
          throw err;
        }
        consecutivePollErrors++;
        if (consecutivePollErrors >= 20) {
          throw new Error(
            `Lost connection polling Proxmox task on ${taskNode} (${upid}): ${extractProxmoxError(err)}`
          );
        }
      }
    }

    throw new Error(
      `Timed out after ${Math.round(timeoutMs / 60000)}m waiting for Proxmox task on ${taskNode}: ${upid}`
    );
  }

  /**
   * Register the VM/CT in Proxmox Datacenter HA Manager (state='started') for automatic start & failover.
   */
  async ensureHaResource(
    vmid: number,
    guestType: 'lxc' | 'qemu',
    state: 'started' | 'stopped' | 'enabled' | 'disabled' = 'started'
  ): Promise<{ haEnabled: boolean; haError?: string }> {
    const sid = guestType === 'qemu' ? `vm:${vmid}` : `ct:${vmid}`;
    const haGroup = cleanEnvValue(process.env.PROXMOX_HA_GROUP);
    const maxRestart = parseInt(process.env.PROXMOX_HA_MAX_RESTART || '2', 10);
    const maxRelocate = parseInt(process.env.PROXMOX_HA_MAX_RELOCATE || '1', 10);

    try {
      const createParams = new URLSearchParams();
      createParams.append('sid', sid);
      createParams.append('state', state);
      createParams.append('max_restart', String(maxRestart));
      createParams.append('max_relocate', String(maxRelocate));
      createParams.append('comment', 'CyberRange CTF Managed HA');
      if (haGroup) createParams.append('group', haGroup);

      await this.client.post('/cluster/ha/resources', createParams.toString(), {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      });
      console.log(`[ProxmoxService] HA enabled for ${sid} (state=${state})`);
      return { haEnabled: true };
    } catch (createErr: any) {
      const errMsg = extractProxmoxError(createErr);
      // If resource already exists in HA, update its state
      if (errMsg.toLowerCase().includes('already') || createErr?.response?.status === 400) {
        try {
          const updateParams = new URLSearchParams();
          updateParams.append('state', state);
          updateParams.append('max_restart', String(maxRestart));
          updateParams.append('max_relocate', String(maxRelocate));
          if (haGroup) updateParams.append('group', haGroup);

          await this.client.put(`/cluster/ha/resources/${encodeURIComponent(sid)}`, updateParams.toString(), {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          });
          console.log(`[ProxmoxService] HA updated for ${sid} (state=${state})`);
          return { haEnabled: true };
        } catch (updateErr: any) {
          const upMsg = extractProxmoxError(updateErr);
          console.warn(`[ProxmoxService] HA registration warning for ${sid}: ${upMsg}`);
          return { haEnabled: false, haError: upMsg };
        }
      }
      console.warn(`[ProxmoxService] HA registration warning for ${sid}: ${errMsg}`);
      return { haEnabled: false, haError: errMsg };
    }
  }

  /**
   * Remove a VM/CT from Proxmox HA Manager BEFORE stopping/destroying it (required by Proxmox HA).
   */
  async removeHaResource(vmid: number, guestType: 'lxc' | 'qemu'): Promise<void> {
    const sid = guestType === 'qemu' ? `vm:${vmid}` : `ct:${vmid}`;
    try {
      await this.client.delete(`/cluster/ha/resources/${encodeURIComponent(sid)}`);
      console.log(`[ProxmoxService] Removed ${sid} from Proxmox HA Manager`);

      // Wait briefly until HA Manager releases the service entry (max 10s)
      for (let i = 0; i < 10; i++) {
        await new Promise((r) => setTimeout(r, 1000));
        try {
          await this.client.get(`/cluster/ha/resources/${encodeURIComponent(sid)}`);
        } catch {
          // 404/error means removed from HA CRM
          break;
        }
      }
    } catch {
      // Not in HA or already removed
    }
  }

  /**
   * Ensure guest is actually started and running in Proxmox, with verification retry.
   */
  async ensureGuestStarted(
    node: string,
    vmid: number,
    guestType: 'lxc' | 'qemu',
    shouldCancel?: () => boolean
  ): Promise<void> {
    const apiKind = guestType === 'qemu' ? 'qemu' : 'lxc';

    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const statusRes = await this.client.get(`/nodes/${node}/${apiKind}/${vmid}/status/current`);
        if (statusRes.data?.data?.status === 'running') {
          console.log(`[ProxmoxService] ${apiKind.toUpperCase()} ${vmid} on ${node} is already RUNNING.`);
          return;
        }
      } catch {
        // Proceed to issue start
      }

      console.log(`[ProxmoxService] Starting ${apiKind.toUpperCase()} ${vmid} on ${node} (attempt ${attempt}/2)...`);
      try {
        const startRes = await this.client.post(`/nodes/${node}/${apiKind}/${vmid}/status/start`);
        await this.waitForTask(node, startRes.data?.data, 10 * 60 * 1000, shouldCancel);
      } catch (startErr: any) {
        const msg = extractProxmoxError(startErr);
        if (!msg.toLowerCase().includes('already running')) {
          if (attempt === 2) throw startErr;
          console.warn(`[ProxmoxService] Start attempt ${attempt} warning on ${vmid}: ${msg}`);
        }
      }

      // Give Proxmox status a moment to settle and confirm running
      await new Promise((r) => setTimeout(r, 2000));
      try {
        const checkRes = await this.client.get(`/nodes/${node}/${apiKind}/${vmid}/status/current`);
        if (checkRes.data?.data?.status === 'running') {
          console.log(`[ProxmoxService] Confirmed ${apiKind.toUpperCase()} ${vmid} on ${node} is RUNNING.`);
          return;
        }
      } catch {
        // retry loop
      }
    }

    throw new Error(`${apiKind.toUpperCase()} ${vmid} on ${node} did not reach RUNNING state after 2 start attempts.`);
  }

  async findGuestLocation(vmid: number): Promise<GuestLocation | null> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const items = res.data?.data || [];
      const found = items.find((item: any) => Number(item.vmid) === Number(vmid));
      if (found && found.node) {
        const rawTags = typeof found.tags === 'string' ? found.tags : '';
        const tags = rawTags
          .split(';')
          .map((t: string) => t.trim().toLowerCase())
          .filter(Boolean);
        return {
          node: String(found.node),
          type: found.type === 'qemu' ? 'qemu' : 'lxc',
          name: found.name ? String(found.name) : undefined,
          tags,
          status: found.status ? String(found.status) : undefined,
          isTemplate: found.template === 1 || found.template === true,
        };
      }
    } catch (err: any) {
      console.warn(`[ProxmoxService] findGuestLocation(${vmid}) failed:`, extractProxmoxError(err));
    }
    return null;
  }

  // Kufiri i sigurisë: lejon operacionet shkatërruese/exec/HA vetëm mbi makina studentore (jo template)
  // me prefiksin `ctf-` në emër ose tag-un `ctf-managed`.
  assertManagedGuest(loc: GuestLocation, vmid: number): void {
    const guestName = String(loc.name || '').trim().toLowerCase();
    const guestTags = Array.isArray(loc.tags) ? loc.tags : [];
    const isManaged = guestName.startsWith('ctf-') || guestTags.includes('ctf-managed');
    if (loc.isTemplate || !isManaged) {
      throw new Error(
        `Refuzohet operacioni mbi VMID ${vmid} ("${loc.name || 'pa-emër'}"): nuk është makinë e menaxhuar e platformës (kërkohet prefiksi ctf- ose tag-u ctf-managed).`
      );
    }
  }

  async resolveStorageForNode(
    node: string,
    requestedStorage: string | undefined,
    requiredContent: 'rootdir' | 'images'
  ): Promise<string | undefined> {
    try {
      const res = await this.client.get(`/nodes/${node}/storage`, {
        params: { enabled: 1, content: requiredContent },
      });
      const available: any[] = Array.isArray(res.data?.data) ? res.data.data : [];
      if (available.length === 0) return requestedStorage;

      const names = available.map((s) => String(s.storage));
      if (requestedStorage && names.includes(requestedStorage)) {
        return requestedStorage;
      }

      if (requestedStorage) {
        console.warn(
          `[ProxmoxService] Storage '${requestedStorage}' on node ${node} does not support '${requiredContent}'. Available: [${names.join(', ')}]`
        );
      }

      for (const pref of ['TrueNas', 'local-lvm', 'local']) {
        if (names.includes(pref)) return pref;
      }
      return names[0];
    } catch {
      return requestedStorage;
    }
  }

  async resolveBridgeForNode(node: string, existingNet0?: string): Promise<string> {
    const existingBridgeMatch = existingNet0 ? String(existingNet0).match(/bridge=([^,\s]+)/i) : null;
    const existingBridge = existingBridgeMatch?.[1];

    const validBridges = new Set<string>();
    try {
      const [netRes, vnetRes] = await Promise.all([
        this.client.get(`/nodes/${node}/network`).catch(() => null),
        this.client.get('/cluster/sdn/vnets').catch(() => null),
      ]);

      const ifaces = netRes?.data?.data || [];
      for (const iface of ifaces) {
        if (
          iface?.iface &&
          (iface.type === 'bridge' || iface.type === 'OVSBridge' || iface.iface === 'localnetwork')
        ) {
          validBridges.add(String(iface.iface));
        }
      }

      const vnets = vnetRes?.data?.data || [];
      for (const vnet of vnets) {
        if (vnet?.vnet) {
          validBridges.add(String(vnet.vnet));
        }
      }
    } catch {
      // ignore discovery failures
    }

    if (validBridges.size > 0) {
      if (existingBridge && validBridges.has(existingBridge)) {
        return existingBridge;
      }
      if (this.config.defaultBridge && validBridges.has(this.config.defaultBridge)) {
        return this.config.defaultBridge;
      }
      if (validBridges.has('localnetwork')) {
        return 'localnetwork';
      }
      if (validBridges.has('vmbr0')) {
        return 'vmbr0';
      }
      return Array.from(validBridges)[0];
    }

    return existingBridge || this.config.defaultBridge || 'localnetwork';
  }

  async allocateFallbackStaticIp(): Promise<{ ip: string; gateway: string } | null> {
    const subnetBase = cleanEnvValue(process.env.PROXMOX_FALLBACK_SUBNET) || '192.168.200';
    const gateway = cleanEnvValue(process.env.PROXMOX_FALLBACK_GATEWAY) || `${subnetBase}.1`;
    const startRange = 160;
    const endRange = 240;

    try {
      const usedIps = new Set<string>([
        gateway,
        `${subnetBase}.11`,
        `${subnetBase}.12`,
        `${subnetBase}.13`,
        `${subnetBase}.14`,
        `${subnetBase}.15`,
        `${subnetBase}.201`,
        `${subnetBase}.202`,
        `${subnetBase}.203`,
        `${subnetBase}.204`,
      ]);

      const clusterRes = await this.client.get('/cluster/resources?type=vm');
      const items = clusterRes.data?.data || [];
      for (const item of items) {
        if (item.node && item.vmid && item.type === 'lxc') {
          try {
            if (item.status === 'running') {
              const ifRes = await this.client
                .get(`/nodes/${item.node}/lxc/${item.vmid}/interfaces`)
                .catch(() => null);
              for (const iface of ifRes?.data?.data || []) {
                if (iface.inet) usedIps.add(String(iface.inet).split('/')[0].trim());
              }
            }
            const cfgRes = await this.client
              .get(`/nodes/${item.node}/lxc/${item.vmid}/config`)
              .catch(() => null);
            const net0 = String(cfgRes?.data?.data?.net0 || '');
            const ipMatch = net0.match(/ip=(\d+\.\d+\.\d+\.\d+)/);
            if (ipMatch) usedIps.add(ipMatch[1]);
          } catch {
            // ignore
          }
        }
      }

      for (let i = startRange; i <= endRange; i++) {
        const candidate = `${subnetBase}.${i}`;
        if (!usedIps.has(candidate)) {
          return { ip: candidate, gateway };
        }
      }
    } catch (err: any) {
      console.warn('[ProxmoxService] allocateFallbackStaticIp failed:', extractProxmoxError(err));
    }

    return null;
  }

  async getNextVmId(reservedSet?: Set<number>): Promise<number> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const vms = res.data?.data || [];
      const usedIds = new Set<number>(vms.map((v: any) => parseInt(v.vmid, 10)));
      if (reservedSet) {
        for (const id of reservedSet) usedIds.add(id);
      }

      let candidate = 300;
      while (usedIds.has(candidate)) {
        candidate++;
      }
      return candidate;
    } catch {
      try {
        const res = await this.client.get('/cluster/nextid');
        if (res.data?.data) {
          let next = Math.max(300, parseInt(res.data.data, 10));
          while (reservedSet?.has(next)) next++;
          return next;
        }
      } catch {
        // ignore
      }
      for (let i = 0; i < 100; i++) {
        const fallbackId = Math.floor(Math.random() * 600) + 300;
        if (!reservedSet?.has(fallbackId)) return fallbackId;
      }
      throw new Error('Could not allocate an unreserved Proxmox VMID');
    }
  }

  /**
   * Prepare & validate Proxmox target parameters BEFORE starting slow async clone.
   */
  async prepareProvisionTarget(
    targetNodeInput: string,
    templateId: number,
    expectedType: 'lxc' | 'qemu',
    reservedVmIds?: Set<number>
  ): Promise<{
    vmid: number;
    sourceNode: string;
    targetNode: string;
    location: GuestLocation;
  }> {
    const location = await this.findGuestLocation(templateId);
    if (!location) {
      throw new Error(
        `Template/Machine ID ${templateId} was not found in Proxmox cluster (${this.config.baseUrl}, auth=${this.getAuthModeLabel()}).`
      );
    }

    if (location.type !== expectedType) {
      throw new Error(
        `ID ${templateId} (${location.name || templateId}) on ${location.node} is ${
          location.type === 'qemu' ? 'QEMU VM' : 'LXC Container'
        }, not ${expectedType.toUpperCase()}. Check challenge Runtime Type.`
      );
    }

    if (expectedType === 'lxc' && !location.isTemplate && location.status === 'running') {
      throw new Error(
        `LXC CT ${templateId} (${location.name || templateId}) on ${location.node} is currently RUNNING and not a Template. Convert CT ${templateId} to a Template or stop it in Proxmox before cloning.`
      );
    }

    const sourceNode = location.node || this.config.defaultNode;
    const targetNode = targetNodeInput && targetNodeInput !== 'AUTO' ? targetNodeInput : sourceNode;
    const vmid = await this.getNextVmId(reservedVmIds);

    return { vmid, sourceNode, targetNode, location };
  }

  /**
   * Clone, configure hardware & DHCP, START, enable HA, and discover IP for Proxmox LXC CT.
   */
  async provisionLxc(
    node: string,
    templateId: number,
    hostname: string,
    specs: HardwareSpecs,
    preAllocatedVmid?: number,
    shouldCancel?: () => boolean
  ): Promise<ProvisionResult> {
    const emit = (msg: string) => {
      console.log(`[ProxmoxService] ${msg}`);
      specs.onProgress?.(msg);
    };

    const location = await this.findGuestLocation(templateId);
    if (!location && specs.sourceNode == null) {
      throw new Error(
        `Template/Container ID ${templateId} was not found in Proxmox cluster (${this.config.baseUrl}, auth=${this.getAuthModeLabel()}).`
      );
    }

    if (location?.type === 'qemu') {
      throw new Error(
        `ID ${templateId} (${location.name || templateId}) on ${location.node} is a QEMU VM, not an LXC container.`
      );
    }

    if (location && !location.isTemplate && location.status === 'running') {
      throw new Error(
        `LXC CT ${templateId} (${location.name || templateId}) on ${location.node} is currently RUNNING and not a Template. Convert CT ${templateId} to a Template or stop it in Proxmox before cloning.`
      );
    }

    const sourceNode = specs.sourceNode || location?.node || node || this.config.defaultNode;
    const targetNode = node && node !== 'AUTO' ? node : sourceNode;
    const vmid = preAllocatedVmid || (await this.getNextVmId());
    const safeHostname =
      hostname.replace(/[^a-zA-Z0-9-]/g, '-').replace(/-+$/, '').slice(0, 63) || `ctf-${vmid}`;
    const resolvedStorage = await this.resolveStorageForNode(
      targetNode,
      specs.storagePool || this.config.defaultStorage,
      'rootdir'
    );

    emit(
      `1/6 Duke klonuar LXC CT ${templateId} (${sourceNode}) -> VMID ${vmid} në nyjen ${targetNode} (storage: ${
        resolvedStorage || 'default'
      })...`
    );

    let actualNode = targetNode;

    // 1. Clone LXC (waits up to 60 min for slow storage / TrueNas / low-perf servers)
    if (sourceNode === targetNode) {
      try {
        const clonePayload: Record<string, any> = {
          newid: vmid,
          hostname: safeHostname,
          full: 1,
        };
        if (resolvedStorage) clonePayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, clonePayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
      } catch (sameCloneErr: any) {
        if (shouldCancel?.()) throw sameCloneErr;
        if (resolvedStorage) {
          console.warn(
            `[ProxmoxService] LXC clone with storage='${resolvedStorage}' failed (${extractProxmoxError(
              sameCloneErr
            )}). Retrying with template default storage...`
          );
          const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
            newid: vmid,
            hostname: safeHostname,
            full: 1,
          });
          await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
        } else {
          throw new Error(`Proxmox LXC clone failed on ${sourceNode}: ${extractProxmoxError(sameCloneErr)}`);
        }
      }
      actualNode = targetNode;
    } else {
      try {
        const crossPayload: Record<string, any> = {
          newid: vmid,
          target: targetNode,
          hostname: safeHostname,
          full: 1,
        };
        if (resolvedStorage) crossPayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, crossPayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
        actualNode = targetNode;
      } catch (crossCloneErr: any) {
        if (shouldCancel?.()) throw crossCloneErr;
        console.warn(
          `[ProxmoxService] Direct cross-node LXC clone ${sourceNode} -> ${targetNode} rejected (${extractProxmoxError(
            crossCloneErr
          )}). Cloning on ${sourceNode} and migrating...`
        );
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
          newid: vmid,
          hostname: safeHostname,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
        actualNode = sourceNode;

        try {
          const migPayload: Record<string, any> = { target: targetNode };
          if (resolvedStorage) migPayload['target-storage'] = resolvedStorage;
          const migRes = await this.client.post(`/nodes/${sourceNode}/lxc/${vmid}/migrate`, migPayload);
          await this.waitForTask(sourceNode, migRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
          actualNode = targetNode;
        } catch (migErr: any) {
          console.warn(
            `[ProxmoxService] LXC offline migration ${sourceNode} -> ${targetNode} failed (${extractProxmoxError(
              migErr
            )}); continuing on ${sourceNode}.`
          );
          actualNode = sourceNode;
        }
      }
    }

    // 2. Apply Hardware Specs & Bridge/DHCP network
    emit(`2/6 Duke aplikuar CPU/RAM, diskun dhe rrjetin (DHCP) për CT ${vmid} në ${actualNode}...`);
    let currentCfg: Record<string, any> = {};
    try {
      const cfgRes = await this.client.get(`/nodes/${actualNode}/lxc/${vmid}/config`);
      currentCfg = cfgRes.data?.data || {};
    } catch {
      // ignore
    }

    const hwPayload: Record<string, any> = {};
    if (specs.cores) hwPayload.cores = specs.cores;
    if (specs.memoryMB) hwPayload.memory = specs.memoryMB;
    if (specs.swapMB !== undefined) hwPayload.swap = specs.swapMB;
    // Vendosim tag-un ctf-managed për identifikim të sigurt të pronësisë në Proxmox.
    const existingLxcTags = typeof currentCfg.tags === 'string'
      ? currentCfg.tags.split(';').map((t: string) => t.trim()).filter(Boolean)
      : [];
    if (!existingLxcTags.includes('ctf-managed')) {
      hwPayload.tags = [...existingLxcTags, 'ctf-managed'].join(';');
    }

    if (Object.keys(hwPayload).length > 0) {
      try {
        await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, hwPayload);
      } catch (hwErr: any) {
        console.warn(`[ProxmoxService] CPU/RAM warning on CT ${vmid}:`, extractProxmoxError(hwErr));
      }
    }

    const existingNet0 = typeof currentCfg.net0 === 'string' ? currentCfg.net0 : '';
    const resolvedBridge = await this.resolveBridgeForNode(actualNode, existingNet0);
    const hwaddrMatch = existingNet0.match(/hwaddr=([^,\s]+)/i);
    const hwaddrPart = hwaddrMatch ? `hwaddr=${hwaddrMatch[1]},` : '';
    const dhcpNet0 = `name=eth0,bridge=${resolvedBridge},${hwaddrPart}ip=dhcp`;

    try {
      await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, { net0: dhcpNet0 });
    } catch (netErr: any) {
      console.warn(`[ProxmoxService] net0 config warning on CT ${vmid}:`, extractProxmoxError(netErr));
    }

    // Resize rootfs only if requested > template disk
    if (specs.diskGB && specs.diskGB > 0) {
      try {
        const currentGB = parseDiskSizeGB(currentCfg.rootfs);
        if (specs.diskGB > currentGB) {
          const resizeRes = await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/resize`, {
            disk: 'rootfs',
            size: `${specs.diskGB}G`,
          });
          if (resizeRes.data?.data) {
            await this.waitForTask(actualNode, resizeRes.data.data, 15 * 60 * 1000, shouldCancel);
          }
        }
      } catch (resizeErr: any) {
        console.warn(`[ProxmoxService] LXC disk resize skipped on ${vmid}:`, extractProxmoxError(resizeErr));
      }
    }

    // 3. Start the container & confirm it is RUNNING
    emit(`3/6 Duke nisur (START) kontejnerin CT ${vmid} në nyjen ${actualNode}...`);
    await this.ensureGuestStarted(actualNode, vmid, 'lxc', shouldCancel);

    // 4. Register in Proxmox High Availability (HA: ct:<vmid>, state=started)
    let haResult: { haEnabled: boolean; haError?: string } = { haEnabled: false };
    if (specs.enableHa !== false) {
      emit(`4/6 Duke aktivizuar Proxmox High Availability (HA) për ct:${vmid}...`);
      haResult = await this.ensureHaResource(vmid, 'lxc', 'started');
    }

    // 5. Poll for DHCP IPv4 address (generous wait for slower servers)
    emit(`5/6 Duke zbuluar adresën IP të CT ${vmid} (DHCP / Rrjeti ${resolvedBridge})...`);
    let ipAddress = await this.pollLxcIp(actualNode, vmid, 24, 2000);

    // Static IP pool fallback ONLY if DHCP yielded no IP after polling
    if (!ipAddress && process.env.PROXMOX_STATIC_FALLBACK !== 'false') {
      const staticFallback = await this.allocateFallbackStaticIp();
      if (staticFallback) {
        const staticNet0 = `name=eth0,bridge=${resolvedBridge},${hwaddrPart}ip=${staticFallback.ip}/24,gw=${staticFallback.gateway}`;
        console.warn(
          `[ProxmoxService] CT ${vmid} got no DHCP IP after polling. Assigning free pool IP: ${staticFallback.ip}/24...`
        );
        try {
          await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, { net0: staticNet0 });
          await new Promise((r) => setTimeout(r, 3000));
          ipAddress = (await this.pollLxcIp(actualNode, vmid, 5, 1500)) || staticFallback.ip;
        } catch (staticErr: any) {
          console.warn(`[ProxmoxService] Static IP fallback warning on CT ${vmid}:`, extractProxmoxError(staticErr));
        }
      }
    }

    // 6. Wait for guest service port to accept connections before marking ready
    await this.verifyGuestPortReadiness(ipAddress, specs, 3000, emit, shouldCancel);

    return {
      vmid,
      node: actualNode,
      ipAddress,
      status: 'RUNNING',
      hostname: safeHostname,
      haEnabled: haResult.haEnabled,
      haError: haResult.haError ?? null,
    };
  }

  /**
   * Clone, configure hardware, START, enable HA, and discover IP for Proxmox QEMU VM.
   */
  async provisionVm(
    node: string,
    templateId: number,
    name: string,
    specs: HardwareSpecs,
    preAllocatedVmid?: number,
    shouldCancel?: () => boolean
  ): Promise<ProvisionResult> {
    const emit = (msg: string) => {
      console.log(`[ProxmoxService] ${msg}`);
      specs.onProgress?.(msg);
    };

    const location = await this.findGuestLocation(templateId);
    if (!location && specs.sourceNode == null) {
      throw new Error(
        `QEMU Template/VM ID ${templateId} was not found in Proxmox cluster (${this.config.baseUrl}, auth=${this.getAuthModeLabel()}).`
      );
    }

    if (location?.type === 'lxc') {
      throw new Error(
        `ID ${templateId} (${location.name || templateId}) on ${location.node} is an LXC container, not a QEMU VM.`
      );
    }

    const sourceNode = specs.sourceNode || location?.node || node || this.config.defaultNode;
    const targetNode = node && node !== 'AUTO' ? node : sourceNode;
    const vmid = preAllocatedVmid || (await this.getNextVmId());
    const safeName =
      name.replace(/[^a-zA-Z0-9-]/g, '-').replace(/-+$/, '').slice(0, 63) || `ctf-vm-${vmid}`;
    const resolvedStorage = await this.resolveStorageForNode(
      targetNode,
      specs.storagePool || this.config.defaultStorage,
      'images'
    );

    emit(
      `1/6 Duke klonuar QEMU VM ${templateId} (${sourceNode}) -> VMID ${vmid} në nyjen ${targetNode} (storage: ${
        resolvedStorage || 'default'
      })...`
    );

    let actualNode = targetNode;

    // 1. Clone QEMU VM
    if (sourceNode === targetNode) {
      try {
        const clonePayload: Record<string, any> = {
          newid: vmid,
          name: safeName,
          full: 1,
        };
        if (resolvedStorage) clonePayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, clonePayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
      } catch (sameErr: any) {
        if (shouldCancel?.()) throw sameErr;
        if (resolvedStorage) {
          console.warn(
            `[ProxmoxService] VM clone with storage='${resolvedStorage}' failed (${extractProxmoxError(
              sameErr
            )}). Retrying default storage...`
          );
          const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
            newid: vmid,
            name: safeName,
            full: 1,
          });
          await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
        } else {
          throw new Error(`Proxmox VM clone failed on ${sourceNode}: ${extractProxmoxError(sameErr)}`);
        }
      }
      actualNode = targetNode;
    } else {
      try {
        const crossPayload: Record<string, any> = {
          newid: vmid,
          target: targetNode,
          name: safeName,
          full: 1,
        };
        if (resolvedStorage) crossPayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, crossPayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
        actualNode = targetNode;
      } catch (crossCloneErr: any) {
        if (shouldCancel?.()) throw crossCloneErr;
        console.warn(
          `[ProxmoxService] Direct cross-node VM clone ${sourceNode} -> ${targetNode} rejected (${extractProxmoxError(
            crossCloneErr
          )}). Cloning on ${sourceNode} and migrating...`
        );
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
          newid: vmid,
          name: safeName,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
        actualNode = sourceNode;

        try {
          const migPayload: Record<string, any> = {
            target: targetNode,
            'with-local-disks': 1,
          };
          if (resolvedStorage) migPayload.targetstorage = resolvedStorage;
          const migRes = await this.client.post(`/nodes/${sourceNode}/qemu/${vmid}/migrate`, migPayload);
          await this.waitForTask(sourceNode, migRes.data?.data, DEFAULT_LONG_TASK_TIMEOUT_MS, shouldCancel);
          actualNode = targetNode;
        } catch (migErr: any) {
          console.warn(
            `[ProxmoxService] VM offline migration ${sourceNode} -> ${targetNode} failed (${extractProxmoxError(
              migErr
            )}); continuing on ${sourceNode}.`
          );
          actualNode = sourceNode;
        }
      }
    }

    // 2. Apply Hardware, Cloud-Init DHCP & Disk Size
    emit(`2/6 Duke aplikuar CPU/RAM, diskun dhe konfigurimin Cloud-Init për VM ${vmid}...`);
    let vmCfg: Record<string, any> = {};
    try {
      const cfgRes = await this.client.get(`/nodes/${actualNode}/qemu/${vmid}/config`);
      vmCfg = cfgRes.data?.data || {};
    } catch {
      // ignore
    }

    const configPayload: Record<string, any> = {};
    if (specs.cores) configPayload.cores = specs.cores;
    if (specs.memoryMB) configPayload.memory = specs.memoryMB;
    // Vendosim tag-un ctf-managed për identifikim të sigurt të pronësisë në Proxmox.
    const existingVmTags = typeof vmCfg.tags === 'string'
      ? vmCfg.tags.split(';').map((t: string) => t.trim()).filter(Boolean)
      : [];
    if (!existingVmTags.includes('ctf-managed')) {
      configPayload.tags = [...existingVmTags, 'ctf-managed'].join(';');
    }

    const hasCloudInit = Object.values(vmCfg).some((val) => typeof val === 'string' && val.includes('cloudinit'));
    if (hasCloudInit) {
      configPayload.ipconfig0 = 'ip=dhcp';
    }

    if (Object.keys(configPayload).length > 0) {
      try {
        await this.client.put(`/nodes/${actualNode}/qemu/${vmid}/config`, configPayload);
      } catch (cfgErr: any) {
        console.warn(`[ProxmoxService] Config warning on VM ${vmid}:`, extractProxmoxError(cfgErr));
      }
    }

    if (specs.diskGB && specs.diskGB > 0) {
      const candidateKeys = [vmCfg.bootdisk, 'scsi0', 'virtio0', 'sata0', 'ide0'].filter(Boolean) as string[];
      const diskKey = candidateKeys.find((k) => typeof vmCfg[k] === 'string' && !vmCfg[k].includes('media=cdrom'));
      if (diskKey) {
        const currentGB = parseDiskSizeGB(vmCfg[diskKey]);
        if (specs.diskGB > currentGB) {
          try {
            const resizeRes = await this.client.put(`/nodes/${actualNode}/qemu/${vmid}/resize`, {
              disk: diskKey,
              size: `${specs.diskGB}G`,
            });
            if (resizeRes.data?.data) {
              await this.waitForTask(actualNode, resizeRes.data.data, 15 * 60 * 1000, shouldCancel);
            }
          } catch (resizeErr: any) {
            console.warn(`[ProxmoxService] VM disk resize skipped on ${vmid}:`, extractProxmoxError(resizeErr));
          }
        }
      }
    }

    // 3. Start VM & verify running
    emit(`3/6 Duke nisur (START) makinën virtuale VM ${vmid} në nyjen ${actualNode}...`);
    await this.ensureGuestStarted(actualNode, vmid, 'qemu', shouldCancel);

    // 4. Register in Proxmox High Availability (HA: vm:<vmid>, state=started)
    let haResult: { haEnabled: boolean; haError?: string } = { haEnabled: false };
    if (specs.enableHa !== false) {
      emit(`4/6 Duke aktivizuar Proxmox High Availability (HA) për vm:${vmid}...`);
      haResult = await this.ensureHaResource(vmid, 'qemu', 'started');
    }

    // 5. Poll for IP via QEMU Guest Agent (generous wait for slow servers)
    emit(`5/6 Duke zbuluar adresën IP të VM ${vmid} (QEMU Guest Agent)...`);
    const ipAddress = await this.pollVmIp(actualNode, vmid, 24);

    if (specs.envVars && Object.keys(specs.envVars).length > 0) {
      await this.tryWriteGuestVerificationEnv(actualNode, vmid, specs.envVars).catch(() => null);
    }

    // 6. Wait for guest service port to accept connections before marking ready
    await this.verifyGuestPortReadiness(ipAddress, specs, 80, emit, shouldCancel);

    return {
      vmid,
      node: actualNode,
      ipAddress,
      status: 'RUNNING',
      hostname: safeName,
      haEnabled: haResult.haEnabled,
      haError: haResult.haError ?? null,
    };
  }

  private async verifyGuestPortReadiness(
    ipAddress: string | undefined,
    specs: HardwareSpecs,
    defaultPort: number,
    emit: (msg: string) => void,
    shouldCancel?: () => boolean
  ): Promise<void> {
    const connType = (specs.connectionType || 'HTTP').toUpperCase();
    const targetPort = specs.internalPort || (connType === 'SSH' ? 22 : defaultPort);
    if (!ipAddress) {
      emit(`6/6 Online për pak — duke përgatitur publikimin dhe verifikimin e shërbimit...`);
      return;
    }

    emit(
      `6/6 Online për pak — duke verifikuar shërbimin (${ipAddress}:${targetPort}, ${connType})...`
    );

    const ready = await waitForServiceReady({
      targets: [{ host: ipAddress, port: targetPort }],
      connectionType: connType,
      timeoutMs: DEFAULT_READINESS_TIMEOUT_MS,
      intervalMs: 2000,
      shouldCancel,
    });

    if (!ready) {
      console.warn(
        `[ProxmoxService] Guest readiness probe timed out after ${DEFAULT_READINESS_TIMEOUT_MS}ms for ${ipAddress}:${targetPort}; handing off to Core-Backend.`
      );
    }
  }

  /**
   * Detach from HA, stop, and completely purge LXC container and its disks from Proxmox storage
   */
  async destroyLxc(node: string, vmid: number): Promise<void> {
    const location = await this.findGuestLocation(vmid);
    // Idempotente: nëse kontejneri nuk ekziston më në klaster, mos dështo pastrimin.
    if (!location) {
      console.warn(`[ProxmoxService] LXC ${vmid} not found in cluster (already removed).`);
      return;
    }
    this.assertManagedGuest(location, vmid);
    const targetNode = assertValidNodeName(location.node || node || this.config.defaultNode);
    console.log(`[ProxmoxService] Removing HA, stopping & purging LXC CT ${vmid} on ${targetNode}...`);

    await this.removeHaResource(vmid, 'lxc');

    try {
      const stopRes = await this.client.post(`/nodes/${targetNode}/lxc/${vmid}/status/stop`);
      await this.waitForTask(targetNode, stopRes.data?.data, 120000);
    } catch {
      // Already stopped or missing
    }

    try {
      const delRes = await this.client.delete(`/nodes/${targetNode}/lxc/${vmid}?purge=1&force=1`);
      if (delRes.data?.data) {
        await this.waitForTask(targetNode, delRes.data.data, 10 * 60 * 1000);
      }
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      const lower = msg.toLowerCase();
      if (err?.response?.status === 404 || lower.includes('does not exist') || lower.includes('not found')) {
        console.warn(`[ProxmoxService] LXC ${vmid} already removed on ${targetNode}.`);
        return;
      }
      throw new Error(`Failed to delete LXC ${vmid} on ${targetNode}: ${msg}`);
    }
  }

  /**
   * Detach from HA, stop, and completely purge QEMU VM and its disks from Proxmox storage
   */
  async destroyVm(node: string, vmid: number): Promise<void> {
    const location = await this.findGuestLocation(vmid);
    // Idempotente: nëse VM-ja nuk ekziston më në klaster, mos dështo pastrimin.
    if (!location) {
      console.warn(`[ProxmoxService] VM ${vmid} not found in cluster (already removed).`);
      return;
    }
    this.assertManagedGuest(location, vmid);
    const targetNode = assertValidNodeName(location.node || node || this.config.defaultNode);
    console.log(`[ProxmoxService] Removing HA, stopping & purging QEMU VM ${vmid} on ${targetNode}...`);

    await this.removeHaResource(vmid, 'qemu');

    try {
      const stopRes = await this.client.post(`/nodes/${targetNode}/qemu/${vmid}/status/stop`);
      await this.waitForTask(targetNode, stopRes.data?.data, 120000);
    } catch {
      // Already stopped or missing
    }

    try {
      const delRes = await this.client.delete(
        `/nodes/${targetNode}/qemu/${vmid}?purge=1&destroy-unreferenced-disks=1`
      );
      if (delRes.data?.data) {
        await this.waitForTask(targetNode, delRes.data.data, 10 * 60 * 1000);
      }
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      const lower = msg.toLowerCase();
      if (err?.response?.status === 404 || lower.includes('does not exist') || lower.includes('not found')) {
        console.warn(`[ProxmoxService] VM ${vmid} already removed on ${targetNode}.`);
        return;
      }
      throw new Error(`Failed to delete VM ${vmid} on ${targetNode}: ${msg}`);
    }
  }

  async pollLxcIp(
    node: string,
    vmid: number,
    maxAttempts = 24,
    intervalMs = 2000
  ): Promise<string | undefined> {
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, intervalMs));
      try {
        const res = await this.client.get(`/nodes/${node}/lxc/${vmid}/interfaces`);
        const ifaces = res.data?.data;
        if (Array.isArray(ifaces)) {
          for (const iface of ifaces) {
            if (iface.name === 'lo') continue;
            if (iface.inet) {
              const ip = String(iface.inet).split('/')[0].trim();
              if (ip && !ip.startsWith('127.') && !ip.startsWith('169.254.')) {
                return ip;
              }
            }
            if (Array.isArray(iface['ip-addresses'])) {
              for (const addr of iface['ip-addresses']) {
                const ip = addr['ip-address'];
                if (
                  addr['ip-address-type'] === 'ipv4' &&
                  ip &&
                  !ip.startsWith('127.') &&
                  !ip.startsWith('169.254.')
                ) {
                  return ip;
                }
              }
            }
          }
        }
      } catch {
        // Continue polling
      }
    }
    return undefined;
  }

  async pollVmIp(node: string, vmid: number, maxAttempts = 24): Promise<string | undefined> {
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, 2500));
      try {
        const res = await this.client.get(`/nodes/${node}/qemu/${vmid}/agent/network-get-interfaces`);
        const result = res.data?.data?.result;
        if (Array.isArray(result)) {
          for (const iface of result) {
            if (iface.name !== 'lo' && Array.isArray(iface['ip-addresses'])) {
              for (const addr of iface['ip-addresses']) {
                const ip = addr['ip-address'];
                if (
                  addr['ip-address-type'] === 'ipv4' &&
                  ip &&
                  !ip.startsWith('127.') &&
                  !ip.startsWith('169.254.')
                ) {
                  return ip;
                }
              }
            }
          }
        }
      } catch {
        // Agent might not be ready yet
      }
    }
    return undefined;
  }

  /**
   * Inspect live status, IP, and HA membership of a Proxmox guest (used for status recovery & reconciliation)
   */
  async inspectGuestRuntimeState(vmid: number): Promise<{
    exists: boolean;
    vmid: number;
    node?: string;
    type?: 'lxc' | 'qemu';
    status?: string;
    locked?: boolean;
    lock?: string;
    ipAddress?: string;
    haManaged?: boolean;
    haState?: string;
  }> {
    const location = await this.findGuestLocation(vmid);
    if (!location) {
      return { exists: false, vmid };
    }

    const apiKind = location.type === 'qemu' ? 'qemu' : 'lxc';
    const sid = location.type === 'qemu' ? `vm:${vmid}` : `ct:${vmid}`;
    const [haRes, cfgRes, ipAddress] = await Promise.all([
      this.client.get(`/cluster/ha/resources/${encodeURIComponent(sid)}`).catch(() => null),
      this.client.get(`/nodes/${location.node}/${apiKind}/${vmid}/config`).catch(() => null),
      location.status === 'running'
        ? location.type === 'qemu'
          ? this.pollVmIp(location.node, vmid, 1)
          : this.pollLxcIp(location.node, vmid, 1, 200)
        : Promise.resolve(undefined),
    ]);

    const haData = haRes?.data?.data;
    const lock = cfgRes?.data?.data?.lock ? String(cfgRes.data.data.lock) : undefined;
    return {
      exists: true,
      vmid,
      node: location.node,
      type: location.type,
      status: location.status,
      locked: Boolean(lock),
      lock,
      ipAddress,
      haManaged: Boolean(haData),
      haState: haData?.state,
    };
  }

  /**
   * Periodically discovers peer cluster node IPs from `/cluster/status` so API calls fail over
   * automatically if the primary PVE management node goes offline or reboots.
   */
  private async refreshClusterEndpointsIfDue(): Promise<void> {
    if (Date.now() - this.lastDiscoveryAt < 5 * 60 * 1000) return;
    this.lastDiscoveryAt = Date.now();
    try {
      const res = await this.client.get('/cluster/status', { timeout: 5000 });
      const items: any[] = Array.isArray(res.data?.data) ? res.data.data : [];
      let port = '8006';
      let protocol = 'https:';
      try {
        const parsed = new URL(this.config.baseUrl);
        if (parsed.port) port = parsed.port;
        if (parsed.protocol) protocol = parsed.protocol;
      } catch {
        // use defaults
      }
      const discovered = items
        .filter((item) => item?.type === 'node' && typeof item.ip === 'string' && item.ip.trim())
        .map((item) => normalizeProxmoxBaseUrl(`${protocol}//${item.ip.trim()}:${port}`));
      for (const ep of discovered) {
        if (!this.clusterEndpoints.includes(ep)) {
          this.clusterEndpoints.push(ep);
        }
      }
    } catch {
      // Cluster status optional; single-node or restricted tokens still work
    }
  }

  async getClusterNodes(strict = false): Promise<any[]> {
    try {
      const res = await this.client.get('/nodes');
      void this.refreshClusterEndpointsIfDue();
      return res.data?.data || [];
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      console.warn(`[ProxmoxService] Failed to get nodes list (${this.config.baseUrl}):`, msg);
      if (strict) {
        throw new Error(`Proxmox API unreachable/unauthenticated: ${msg}`);
      }
      return [
        { node: 'pms1', status: 'online' },
        { node: 'pms2', status: 'online' },
        { node: 'pms3', status: 'online' },
      ];
    }
  }

  async getClusterNodeMetrics(): Promise<ProxmoxNodeMetrics[]> {
    const [nodesRaw, resourcesRes] = await Promise.all([
      this.getClusterNodes(true),
      this.client.get('/cluster/resources?type=vm').catch(() => null),
    ]);

    const guests = resourcesRes?.data?.data || [];
    const guestCountByNode = new Map<string, number>();
    for (const g of guests) {
      if (g.node && g.status === 'running' && g.template !== 1) {
        guestCountByNode.set(g.node, (guestCountByNode.get(g.node) || 0) + 1);
      }
    }

    return nodesRaw.map((n: any) => {
      const nodeName = n.node || n.id || 'pms1';
      const maxMemBytes = Number(n.maxmem || 0);
      const usedMemBytes = Number(n.mem || 0);
      const maxDiskBytes = Number(n.maxdisk || 0);
      const usedDiskBytes = Number(n.disk || 0);
      const ramTotalMB = maxMemBytes > 0 ? Math.round(maxMemBytes / (1024 * 1024)) : 16384;
      const ramUsedMB = usedMemBytes > 0 ? Math.round(usedMemBytes / (1024 * 1024)) : 0;
      const diskTotalGB = maxDiskBytes > 0 ? Math.round(maxDiskBytes / (1024 * 1024 * 1024)) : 200;
      const diskUsedGB = usedDiskBytes > 0 ? Math.round(usedDiskBytes / (1024 * 1024 * 1024)) : 0;
      const cpuFrac = typeof n.cpu === 'number' ? n.cpu : 0;

      return {
        node: nodeName,
        status: n.status || 'online',
        cpuPercent: Math.round(cpuFrac * 1000) / 10,
        maxCpu: Number(n.maxcpu || 4),
        ramUsedMB,
        ramTotalMB,
        freeRamMB: Math.max(0, ramTotalMB - ramUsedMB),
        diskUsedGB,
        diskTotalGB,
        freeDiskGB: Math.max(0, diskTotalGB - diskUsedGB),
        activeGuests: guestCountByNode.get(nodeName) || 0,
        uptime: Number(n.uptime || 0),
      };
    });
  }

  async getTemplates(): Promise<any[]> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const items = res.data?.data || [];
      return items
        .map((t: any) => ({
          vmid: t.vmid,
          name: t.name || `Machine ${t.vmid}`,
          type: t.type === 'lxc' ? 'PROXMOX_CT' : 'PROXMOX_VM',
          node: t.node,
          status: t.status,
          isTemplate: t.template === 1 || t.template === true,
          maxcpu: t.maxcpu || 1,
          maxmemMB: t.maxmem ? Math.round(t.maxmem / (1024 * 1024)) : 1024,
          maxdiskGB: t.maxdisk ? Math.round(t.maxdisk / (1024 * 1024 * 1024)) : 8,
        }))
        .sort((a: any, b: any) => {
          if (a.isTemplate && !b.isTemplate) return -1;
          if (!a.isTemplate && b.isTemplate) return 1;
          return a.vmid - b.vmid;
        });
    } catch (err: any) {
      console.warn('[ProxmoxService] Failed to auto-discover templates:', extractProxmoxError(err));
      return [
        {
          vmid: 101,
          name: 'juice-shop-host-A',
          type: 'PROXMOX_CT',
          node: 'pms1',
          status: 'stopped',
          isTemplate: true,
          maxcpu: 1,
          maxmemMB: 1024,
          maxdiskGB: 8,
        },
      ];
    }
  }

  async getStorages(): Promise<any[]> {
    try {
      const res = await this.client.get('/storage');
      const storages = res.data?.data || [];
      return storages.map((s: any) => ({
        storage: s.storage,
        type: s.type,
        content: s.content,
        shared: s.shared === 1,
      }));
    } catch (err: any) {
      console.warn('[ProxmoxService] Failed to auto-discover storages:', extractProxmoxError(err));
      return [
        { storage: 'TrueNas', type: 'nfs', shared: true },
        { storage: 'local-lvm', type: 'lvmthin', shared: false },
        { storage: 'local', type: 'dir', shared: false },
      ];
    }
  }

  /**
   * Best-effort write of verification env file (/etc/ctf-verify.env) inside QEMU VM via Guest Agent.
   * Non-fatal if QEMU Guest Agent is not installed or disables file-write.
   */
  async tryWriteGuestVerificationEnv(
    node: string,
    vmid: number,
    envVars: Record<string, string>
  ): Promise<void> {
    const lines = Object.entries(envVars)
      .filter(([k, v]) => /^[A-Z0-9_]+$/.test(k) && v !== undefined && v !== null)
      .map(([k, v]) => `${k}=${String(v).replace(/[\r\n]/g, '')}`)
      .join('\n');
    if (!lines) return;

    try {
      await this.client.post(`/nodes/${node}/qemu/${vmid}/agent/file-write`, {
        file: '/etc/ctf-verify.env',
        content: `${lines}\n`,
      });
    } catch {
      // Best-effort only
    }
  }

  /**
   * Execute a verification command inside a running QEMU VM via QEMU Guest Agent.
   */
  async execVmCommand(
    vmid: number,
    command: string,
    timeoutMs = 12000
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const loc = await this.findGuestLocation(vmid);
    if (!loc) {
      throw new Error(`Makina VMID ${vmid} nuk u gjet në klaster.`);
    }
    // Siguri: lejo Guest Agent exec vetëm mbi makina të menaxhuara (ctf- ose tag ctf-managed).
    this.assertManagedGuest(loc, vmid);
    if (loc.type !== 'qemu') {
      throw new Error(
        'Ekzekutimi i komandës via Proxmox API mbështetet vetëm për QEMU VM (me qemu-guest-agent). Për LXC përdorni Kontroll HTTP/API ose Webhook.'
      );
    }

    let pid: number | undefined;
    try {
      const execRes = await this.client.post(`/nodes/${loc.node}/qemu/${vmid}/agent/exec`, {
        command: ['/bin/sh', '-c', command],
      });
      pid = Number(execRes.data?.data?.pid);
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      if (err?.response?.status === 400 && msg.toLowerCase().includes('command')) {
        const legacyRes = await this.client.post(`/nodes/${loc.node}/qemu/${vmid}/agent/exec`, {
          command: '/bin/sh',
          'input-data': `${command}\n`,
        });
        pid = Number(legacyRes.data?.data?.pid);
      } else {
        throw new Error(`Dështoi QEMU Guest Agent exec: ${msg}`);
      }
    }

    if (!pid || isNaN(pid)) {
      throw new Error('QEMU Guest Agent nuk ktheu PID të vlefshëm.');
    }

    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 400));
      const statusRes = await this.client.get(
        `/nodes/${loc.node}/qemu/${vmid}/agent/exec-status`,
        { params: { pid } }
      );
      const st = statusRes.data?.data;
      if (st && Number(st.exited) === 1) {
        return {
          exitCode: typeof st.exitcode === 'number' ? st.exitcode : -1,
          stdout: typeof st['out-data'] === 'string' ? st['out-data'].slice(0, 4000) : '',
          stderr: typeof st['err-data'] === 'string' ? st['err-data'].slice(0, 2000) : '',
        };
      }
    }

    throw new Error(`Komanda e verifikimit në VM ${vmid} kaloi limitin kohor (${timeoutMs}ms).`);
  }
}
