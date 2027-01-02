import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import { dirname, join } from "node:path";

const SDK_SCHEMA_VERSION = "llmmesh.sdk.v1";
const CLIENT_KIND: "omp" | "pi" = "omp";
const DEFAULT_TRANSPORT = "tailscale";
const DEFAULT_TIMEOUT_MS = 1200;
const PROBE_TIMEOUT_MS = 1500;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

interface ExtensionConfig {
	servers: string[];
	host: string;
	transport: string;
	apiToken: string;
	nodeApiKeys: Record<string, string>;
	cachePath: string;
	timeoutMs: number;
}

interface RawConfigFile {
	servers?: unknown;
	host?: unknown;
	transport?: unknown;
	api_token?: unknown;
	node_api_keys?: unknown;
	cache_path?: unknown;
	timeout_ms?: unknown;
}

interface SDKRole {
	role_id?: string;
	name?: string;
	display_name?: string;
	provider_name?: string;
	node_id?: string;
	base_url?: string;
	model?: string;
	model_id?: string;
	models?: string[];
	api?: string;
	auth_mode?: string;
	api_key?: string;
	api_key_env?: string;
	online?: boolean;
	status?: string;
	capabilities?: {
		context_window?: number;
		max_tokens?: number;
		reasoning?: boolean;
		supports_tools?: boolean;
		input?: string[];
		thinking?: Record<string, unknown>;
		compat?: Record<string, unknown>;
	};
	context_window?: number;
	max_tokens?: number;
	reasoning?: boolean;
	input_modalities?: string[];
}

interface SDKManifest {
	schema_version: string;
	generated_at?: string;
	caller_hostname?: string;
	transport?: string;
	roles: Record<string, SDKRole>;
}

interface SyncedRoleRow {
	alias: string;
	providerKey: string;
	baseUrl: string;
	modelId: string;
	contextWindow: number;
	online: boolean;
}

interface SyncOutcome {
	ok: boolean;
	source: "primary" | "follower" | "cache" | "none";
	serverUrl?: string;
	rows: SyncedRoleRow[];
	pruned: string[];
	warnings: string[];
	error?: string;
}

function expandHome(p: string): string {
	if (p === "~") return homedir();
	if (p.startsWith("~/")) return join(homedir(), p.slice(2));
	return p;
}

function shortLocalHostname(): string {
	const h = hostname().trim();
	const dot = h.indexOf(".");
	return dot > 0 ? h.slice(0, dot) : h || "localhost";
}

function parseServerList(value: unknown): string[] {
	const items: string[] = [];
	if (typeof value === "string") {
		for (const part of value.split(",")) {
			const clean = part.trim().replace(/\/+$/, "");
			if (clean) items.push(clean);
		}
	} else if (Array.isArray(value)) {
		for (const entry of value) {
			if (typeof entry === "string") {
				const clean = entry.trim().replace(/\/+$/, "");
				if (clean) items.push(clean);
			}
		}
	}
	return items;
}

function parsePositiveInt(value: unknown, fallback: number): number {
	const n = typeof value === "number" ? value : Number.parseInt(String(value ?? ""), 10);
	return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function resolveConfigBaseDir(): string {
	const envDir = process.env.LLMMESH_CONFIG_DIR?.trim();
	if (envDir) return expandHome(envDir);
	const xdg = process.env.XDG_CONFIG_HOME?.trim();
	if (xdg) return join(expandHome(xdg), "llmmesh");
	return join(homedir(), ".config", "llmmesh");
}

async function loadConfig(): Promise<ExtensionConfig> {
	const isPi = CLIENT_KIND === "pi";
	const configBase = resolveConfigBaseDir();
	const configPath = expandHome(
		(isPi ? process.env.LLMMESH_PI_CONFIG?.trim() : process.env.LLMMESH_OMP_CONFIG?.trim()) ||
			join(configBase, isPi ? "pi-extension.json" : "omp-extension.json"),
	);
	let fileCfg: RawConfigFile = {};
	try {
		const raw = await readFile(configPath, "utf8");
		const parsed = JSON.parse(raw);
		if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
			fileCfg = parsed as RawConfigFile;
		}
	} catch {
		// Config file is optional; env vars or cache can still drive startup.
	}

	const envServers = parseServerList(process.env.LLMMESH_SERVERS);
	const fileServers = parseServerList(fileCfg.servers);
	const servers = envServers.length > 0 ? envServers : fileServers;

	const host =
		process.env.LLMMESH_HOST?.trim() ||
		(typeof fileCfg.host === "string" && fileCfg.host.trim()) ||
		shortLocalHostname();

	const transport =
		process.env.LLMMESH_TRANSPORT?.trim() ||
		(typeof fileCfg.transport === "string" && fileCfg.transport.trim()) ||
		DEFAULT_TRANSPORT;

	const apiToken =
		process.env.LLMMESH_API_TOKEN?.trim() ||
		(typeof fileCfg.api_token === "string" && fileCfg.api_token.trim()) ||
		"";

	const nodeApiKeys: Record<string, string> = {};
	if (fileCfg.node_api_keys && typeof fileCfg.node_api_keys === "object" && !Array.isArray(fileCfg.node_api_keys)) {
		for (const [k, v] of Object.entries(fileCfg.node_api_keys as Record<string, unknown>)) {
			if (typeof v === "string" && v.trim()) {
				nodeApiKeys[k.trim()] = v.trim();
			}
		}
	}

	const cachePath = expandHome(
		process.env.LLMMESH_CACHE_PATH?.trim() ||
			(typeof fileCfg.cache_path === "string" && fileCfg.cache_path.trim()) ||
			join(homedir(), ".cache", "llmmesh", isPi ? "pi_registry_cache.json" : "registry_cache.json"),
	);

	const timeoutMs = parsePositiveInt(
		process.env.LLMMESH_TIMEOUT_MS ?? fileCfg.timeout_ms,
		DEFAULT_TIMEOUT_MS,
	);

	return { servers, host, transport, apiToken, nodeApiKeys, cachePath, timeoutMs };
}

function isValidManifest(value: unknown): value is SDKManifest {
	if (!value || typeof value !== "object" || Array.isArray(value)) return false;
	const obj = value as Record<string, unknown>;
	return (
		obj.schema_version === SDK_SCHEMA_VERSION &&
		Boolean(obj.roles) &&
		typeof obj.roles === "object" &&
		!Array.isArray(obj.roles)
	);
}

async function atomicWriteText(targetPath: string, content: string): Promise<void> {
	const dir = dirname(targetPath);
	await mkdir(dir, { recursive: true, mode: 0o700 });
	const tmpPath = join(dir, `.llmmesh-cache-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`);
	try {
		await writeFile(tmpPath, content, { encoding: "utf8", mode: 0o600 });
		await rename(tmpPath, targetPath);
	} catch (err) {
		await unlink(tmpPath).catch(() => {});
		throw err;
	}
}

async function readCachedManifest(cachePath: string): Promise<SDKManifest | null> {
	try {
		const raw = await readFile(cachePath, "utf8");
		if (raw.length > MAX_RESPONSE_BYTES) return null;
		const parsed = JSON.parse(raw);
		return isValidManifest(parsed) ? parsed : null;
	} catch {
		return null;
	}
}

async function detectStaticModelsYmlCollisions(): Promise<string[]> {
	const agentDirs =
		CLIENT_KIND === "pi"
			? new Set<string>([
					expandHome(process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent")),
				])
			: new Set<string>([join(homedir(), ".omp", "agent")]);
	const found = new Set<string>();
	for (const dir of agentDirs) {
		try {
			const text = await readFile(join(dir, "models.yml"), "utf8");
			for (const line of text.split(/\r?\n/)) {
				const m = line.match(/^\s{2}(llmmesh-[A-Za-z0-9._-]+)\s*:/);
				if (m) found.add(m[1]);
			}
		} catch {
			// File missing or unreadable; nothing to warn about.
		}
	}
	return [...found].sort();
}

function buildProviderConfig(
	alias: string,
	role: SDKRole,
	nodeApiKeys: Record<string, string>,
): {
	providerKey: string;
	config: Record<string, unknown>;
	row: SyncedRoleRow;
} | null {
	const baseUrl = typeof role.base_url === "string" ? role.base_url.trim().replace(/\/+$/, "") : "";
	if (!baseUrl) return null;

	const rawModels: string[] = [];
	if (Array.isArray(role.models) && role.models.length > 0) {
		for (const id of role.models) {
			if (typeof id === "string" && id.trim()) rawModels.push(id.trim());
		}
	} else {
		const single = (role.model_id ?? role.model ?? "").trim();
		if (single) rawModels.push(single);
	}
	if (rawModels.length === 0) return null;

	const rawProviderName = typeof role.provider_name === "string" ? role.provider_name.trim() : "";
	const providerKey =
		rawProviderName && rawProviderName.startsWith("llmmesh-")
			? rawProviderName
			: `llmmesh-${(role.role_id || alias).trim()}`;

	const caps = role.capabilities ?? {};
	const contextWindow = parsePositiveInt(caps.context_window ?? role.context_window, 32768);
	const maxTokens = parsePositiveInt(caps.max_tokens ?? role.max_tokens, 8192);
	const reasoning = Boolean(caps.reasoning ?? role.reasoning ?? false);
	const supportsTools = caps.supports_tools !== undefined ? Boolean(caps.supports_tools) : true;
	const inputModalities =
		Array.isArray(caps.input) && caps.input.length > 0
			? caps.input
			: Array.isArray(role.input_modalities) && role.input_modalities.length > 0
				? role.input_modalities
				: ["text"];
	const api = typeof role.api === "string" && role.api.trim() ? role.api.trim() : "openai-completions";

	// OMP runtime-register validation requires a non-empty apiKey string even for keyless local servers.
	let apiKey = "not-needed";
	if (typeof role.api_key === "string" && role.api_key.trim()) {
		apiKey = role.api_key.trim();
	} else if (role.auth_mode === "bearer" && typeof role.api_key_env === "string" && role.api_key_env.trim()) {
		const envName = role.api_key_env.trim();
		apiKey = process.env[envName]?.trim() || nodeApiKeys[envName] || envName;
	}

	const displayName = (role.display_name || role.name || alias).trim();
	const models = rawModels.map((id, idx) => ({
		id,
		name: rawModels.length === 1 && idx === 0 && displayName ? displayName : id,
		api,
		reasoning,
		supportsTools,
		input: inputModalities,
		contextWindow,
		maxTokens,
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
		...(caps.thinking && typeof caps.thinking === "object" ? { thinking: caps.thinking } : {}),
		...(caps.compat && typeof caps.compat === "object" ? { compat: caps.compat } : {}),
	}));

	return {
		providerKey,
		config: {
			baseUrl,
			apiKey,
			api,
			models,
		},
		row: {
			alias: role.role_id || alias,
			providerKey,
			baseUrl,
			modelId: rawModels[0],
			contextWindow,
			online: Boolean(role.online),
		},
	};
}

function formatSyncReport(outcome: SyncOutcome): string {
	const lines: string[] = [];
	const srcLabel = outcome.serverUrl ? `${outcome.source} (${outcome.serverUrl})` : outcome.source;
	if (!outcome.ok) {
		lines.push(`llmmesh sync: no providers loaded (${outcome.error || "no servers/cache available"})`);
	} else if (outcome.rows.length === 0) {
		lines.push(`llmmesh sync [${srcLabel}]: 0 active roles with loaded models`);
	} else {
		lines.push(`llmmesh sync [${srcLabel}] — ${outcome.rows.length} role(s):`);
		const header = ["ALIAS", "BASE_URL", "CTX", "STATE", "SOURCE"];
		const tableRows = outcome.rows.map(r => [
			r.alias,
			r.baseUrl,
			`${Math.round(r.contextWindow / 1024)}k`,
			r.online ? "online" : "offline",
			outcome.source,
		]);
		const widths = header.map((h, i) => Math.max(h.length, ...tableRows.map(row => row[i].length)));
		const fmt = (cols: string[]) => cols.map((c, i) => c.padEnd(widths[i])).join("  ");
		lines.push(fmt(header));
		for (const row of tableRows) lines.push(fmt(row));
	}
	if (outcome.pruned.length > 0) {
		lines.push(`pruned stale providers: ${outcome.pruned.join(", ")}`);
	}
	for (const w of outcome.warnings) {
		lines.push(`warning: ${w}`);
	}
	return lines.join("\n");
}

export default async function (pi: any) {
	const registeredProviders = new Set<string>();

	const applyManifest = (
		manifest: SDKManifest,
		nodeApiKeys: Record<string, string>,
	): { rows: SyncedRoleRow[]; pruned: string[] } => {
		const nextKeys = new Set<string>();
		const rows: SyncedRoleRow[] = [];
		const entries = Object.entries(manifest.roles ?? {}).sort(([a], [b]) => a.localeCompare(b));

		const prepared: Array<{ providerKey: string; config: Record<string, unknown>; row: SyncedRoleRow }> = [];
		for (const [alias, role] of entries) {
			const built = buildProviderConfig(alias, role, nodeApiKeys);
			if (!built) continue;
			nextKeys.add(built.providerKey);
			prepared.push(built);
		}

		const pruned: string[] = [];
		for (const oldKey of [...registeredProviders]) {
			if (!nextKeys.has(oldKey)) {
				pi.unregisterProvider(oldKey);
				registeredProviders.delete(oldKey);
				pruned.push(oldKey);
			}
		}

		for (const item of prepared) {
			pi.registerProvider(item.providerKey, item.config);
			registeredProviders.add(item.providerKey);
			rows.push(item.row);
		}
		return { rows, pruned };
	};

	const syncFromMesh = async (triggerProbe = false): Promise<SyncOutcome> => {
		const cfg = await loadConfig();
		const warnings: string[] = [];

		const staticCollisions = await detectStaticModelsYmlCollisions();
		if (staticCollisions.length > 0) {
			warnings.push(
				`models.yml already defines static provider(s) [${staticCollisions.join(", ")}]; remove duplicates to avoid static + runtime collisions`,
			);
		}

		const authHeaders: Record<string, string> = { Accept: "application/json" };
		if (cfg.apiToken) {
			authHeaders.Authorization = `Bearer ${cfg.apiToken}`;
		}

		if (triggerProbe && cfg.servers.length > 0) {
			for (const srv of cfg.servers) {
				try {
					const probeResp = await fetch(`${srv}/api/v1/probe`, {
						method: "POST",
						headers: authHeaders,
						signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
					});
					if (probeResp.ok) break;
				} catch {
					// Ignore probe errors and try next server.
				}
			}
		}

		const errors: string[] = [];
		const query = new URLSearchParams({
			host: cfg.host,
			transport: cfg.transport,
		}).toString();

		for (let i = 0; i < cfg.servers.length; i++) {
			const srv = cfg.servers[i];
			try {
				const resp = await fetch(`${srv}/api/v1/export/json?${query}`, {
					method: "GET",
					headers: authHeaders,
					signal: AbortSignal.timeout(cfg.timeoutMs),
				});
				if (!resp.ok) {
					errors.push(`${srv}: HTTP ${resp.status}`);
					continue;
				}
				const text = await resp.text();
				if (text.length > MAX_RESPONSE_BYTES) {
					errors.push(`${srv}: manifest exceeds size limit`);
					continue;
				}
				const parsed = JSON.parse(text);
				if (!isValidManifest(parsed)) {
					errors.push(`${srv}: invalid schema_version`);
					continue;
				}
				await atomicWriteText(cfg.cachePath, text).catch(() => {
					warnings.push(`failed to update cache at ${cfg.cachePath}`);
				});
				const { rows, pruned } = applyManifest(parsed, cfg.nodeApiKeys);
				return {
					ok: true,
					source: i === 0 ? "primary" : "follower",
					serverUrl: srv,
					rows,
					pruned,
					warnings,
				};
			} catch (err) {
				errors.push(`${srv}: ${err instanceof Error ? err.message : String(err)}`);
			}
		}

		// Tier 3: Fall back to local cache without blocking or crashing OMP.
		const cached = await readCachedManifest(cfg.cachePath);
		if (cached) {
			if (errors.length > 0) {
				warnings.push(`all servers unreachable (${errors.join("; ")}); using local cache`);
			}
			const { rows, pruned } = applyManifest(cached, cfg.nodeApiKeys);
			return {
				ok: true,
				source: "cache",
				rows,
				pruned,
				warnings,
			};
		}

		return {
			ok: false,
			source: "none",
			rows: [],
			pruned: [],
			warnings,
			error: errors.length > 0 ? errors.join("; ") : "no llmmesh servers configured and no local cache found",
		};
	};

	// Non-blocking startup sync (strictly bounded by timeoutMs per server).
	await syncFromMesh(false).catch(() => {});

	pi.registerCommand("mesh-sync", {
		description: "Sync live llmmesh providers (Primary -> Follower -> Cache); pass 'probe' to probe workers first",
		handler: async (args: string, ctx: any) => {
			const tokens = (args ?? "").trim().toLowerCase().split(/\s+/).filter(Boolean);
			const triggerProbe = tokens.includes("probe");
			const outcome = await syncFromMesh(triggerProbe);
			if (typeof ctx?.modelRegistry?.refreshRuntimeProviders === "function") {
				await ctx.modelRegistry.refreshRuntimeProviders("offline").catch(() => {});
			}
			const report = formatSyncReport(outcome);
			if (ctx?.ui?.notify) {
				ctx.ui.notify(report, outcome.ok ? "info" : "warning");
			}
		},
	});
}
