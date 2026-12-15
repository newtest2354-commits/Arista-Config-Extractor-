const SETTINGS_KV_KEY = "settings";

const CONFIG_LIMITS = [50, 100, 150, 200, 250, 300, 400, 500, "all"];

const CONFIG_SOURCES = {
  TELEGRAM: "telegram",
  GITHUB: "github",
  BOTH: "both"
};

const CONFIG_URLS = {
  telegram: {
    vless: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/telegram/vless/ALL.txt",
    vmess: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/telegram/vmess/ALL.txt",
    ss: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/telegram/ss/ALL.txt",
    trojan: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/telegram/trojan/ALL.txt",
    hysteria2: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/telegram/hysteria2/ALL.txt"
  },
  github: {
    vless: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/github/vless/ALL.txt",
    vmess: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/github/vmess/ALL.txt",
    ss: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/github/ss/ALL.txt",
    trojan: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/github/trojan/ALL.txt",
    hysteria2: "https://github.com/newtest2354-commits/AristaPanel/raw/refs/heads/main/configs.txt/github/hysteria2/ALL.txt"
  }
};

let ALL_CONFIGS_BY_SOURCE = {
  telegram: {
    vless: [],
    ss: [],
    hysteria2: [],
    vmess: [],
    trojan: []
  },
  github: {
    vless: [],
    ss: [],
    hysteria2: [],
    vmess: [],
    trojan: []
  }
};

function detectProtocol(link) {
  const m = String(link).trim().match(/^([a-z0-9+.-]+):\/\//i);
  return m ? m[1].toLowerCase() : null;
}

function decodeBase64Unicode(str) {
  try {
    let normalized = String(str).trim().replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
    while (normalized.length % 4 !== 0) {
      normalized += "=";
    }
    const binary = atob(normalized);
    const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function encodeBase64Unicode(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function decodeVmessBase64(vmessUrl) {
  try {
    const base64Data = vmessUrl.replace('vmess://', '');
    const decoded = decodeBase64Unicode(base64Data);
    if (decoded) {
      return JSON.parse(decoded);
    }
    return null;
  } catch (e) {
    return null;
  }
}

function encodeVmessConfig(config) {
  try {
    const jsonStr = JSON.stringify(config);
    const base64Str = encodeBase64Unicode(jsonStr);
    return `vmess://${base64Str}`;
  } catch (e) {
    return "";
  }
}

function isValidUUID(value) {
  if (!value || typeof value !== "string") {
    return false;
  }

  const normalized = value.trim().toLowerCase();

  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
    normalized
  );
}

function parseConfig(raw) {
  const link = String(raw).trim();
  const protocol = detectProtocol(link);

  if (!protocol) {
    return { valid: false, protocol: null, raw: link };
  }

  const normalizedProtocol =
    protocol === "hy2"
      ? "hysteria2"
      : protocol === "shadowsocks"
        ? "ss"
        : protocol;

  let url;
  try {
    url = new URL(link);
  } catch {
    return {
      valid: false,
      protocol: normalizedProtocol,
      raw: link
    };
  }

  const params = Object.fromEntries(url.searchParams.entries());

  let server = "";
  let port = "";
  let user = "";

  let securityType = "none";
  let tlsEnabled = false;
  let realityEnabled = false;
  let sni = "";
  let fingerprint = "";
  let alpn = "";
  let flow = "";
  let encryption = "";
  let cipherSuites = "";
  let finalMask = "";

  let realityPublicKey = "";
  let realityShortId = "";

  let transportType = "tcp";
  let host = "";
  let path = "";
  let serviceName = "";
  let headerType = "";
  let transportMode = "";

  let authMethod = "";
  let authPassword = "";

  let plugin = "";
  let pluginOpts = "";

  let obfs = "";
  let obfsPassword = "";
  let pinSHA256 = "";

  let congestionControl = "";
  let udpRelayMode = "";
  let quic = "";

  let vmessAid = "";
  let vmessScy = "";
  let vmessType = "";

  let metadataSniPresent = false;
  let metadataFingerprintPresent = false;
  let metadataAlpnPresent = false;

  let uuid = "";
  let uuidValid = null;
  let uuidSupported = false;

  let fragment = "";

  const decodeBase64 = value => {
    if (!value || typeof value !== "string") {
      return "";
    }

    try {
      let normalized = decodeURIComponent(value).trim();

      normalized = normalized
        .replace(/-/g, "+")
        .replace(/_/g, "/")
        .replace(/\s/g, "");

      while (normalized.length % 4 !== 0) {
        normalized += "=";
      }

      return atob(normalized);
    } catch {
      return "";
    }
  };

  const parseSSServerPort = value => {
    if (!value || typeof value !== "string") {
      return {
        server: "",
        port: "443"
      };
    }

    let target = value.trim();

    if (target.startsWith("[") && target.includes("]")) {
      const closeBracket = target.indexOf("]");
      const ipv6Host = target.substring(1, closeBracket);
      const remainder = target.substring(closeBracket + 1);

      if (remainder.startsWith(":")) {
        return {
          server: ipv6Host,
          port: remainder.substring(1) || "443"
        };
      }

      return {
        server: ipv6Host,
        port: "443"
      };
    }

    const colonIndex = target.lastIndexOf(":");

    if (colonIndex !== -1 && target.indexOf(":") === colonIndex) {
      return {
        server: target.substring(0, colonIndex),
        port: target.substring(colonIndex + 1) || "443"
      };
    }

    return {
      server: target,
      port: "443"
    };
  };

  if (
    normalizedProtocol === "vless" ||
    normalizedProtocol === "trojan" ||
    normalizedProtocol === "tuic"
  ) {
    try {
      user = decodeURIComponent(url.username || "");
    } catch {
      user = url.username || "";
    }

    server = url.hostname || "";

    if (url.port) {
      port = url.port;
    } else {
      port = "443";
    }

    if (
      normalizedProtocol === "vless" ||
      normalizedProtocol === "tuic"
    ) {
      uuidSupported = true;
      uuid = user;
      uuidValid = isValidUUID(uuid);
    }

    if (normalizedProtocol === "tuic") {
      transportType = "quic";
    }
  } else if (normalizedProtocol === "ss") {
    try {
      let username = "";

      try {
        username = decodeURIComponent(url.username || "");
      } catch {
        username = url.username || "";
      }

      const hostname = url.hostname || "";
      const urlPort = url.port || "";

      if (username) {
        const decodedUsername = decodeBase64(username);

        if (decodedUsername && decodedUsername.includes("@")) {
          const atIndex = decodedUsername.indexOf("@");
          const credentials = decodedUsername.substring(0, atIndex);
          const serverPort = decodedUsername.substring(atIndex + 1);

          const colonIndex = credentials.indexOf(":");

          if (colonIndex !== -1) {
            authMethod = credentials.substring(0, colonIndex);
            authPassword = credentials.substring(colonIndex + 1);
          }

          const parsedServer = parseSSServerPort(serverPort);

          server = parsedServer.server;
          port = parsedServer.port;
        } else if (decodedUsername && decodedUsername.includes(":")) {
          const colonIndex = decodedUsername.indexOf(":");

          authMethod = decodedUsername.substring(0, colonIndex);
          authPassword = decodedUsername.substring(colonIndex + 1);

          server = hostname;
          port = urlPort || "443";
        } else if (username.includes(":")) {
          const colonIndex = username.indexOf(":");

          authMethod = username.substring(0, colonIndex);
          authPassword = username.substring(colonIndex + 1);

          server = hostname;
          port = urlPort || "443";
        } else {
          const decodedLegacy = decodedUsername || username;

          if (decodedLegacy.includes("@")) {
            const atIndex = decodedLegacy.indexOf("@");
            const credentials = decodedLegacy.substring(0, atIndex);
            const serverPort = decodedLegacy.substring(atIndex + 1);

            const colonIndex = credentials.indexOf(":");

            if (colonIndex !== -1) {
              authMethod = credentials.substring(0, colonIndex);
              authPassword = credentials.substring(colonIndex + 1);
            }

            const parsedServer = parseSSServerPort(serverPort);

            server = parsedServer.server;
            port = parsedServer.port;
          }
        }
      }

      if (!server) {
        server = hostname;
      }

      if (!port) {
        port = urlPort || "443";
      }

      if (!authMethod || !authPassword) {
        const rawSS = link.substring(5);
        const fragmentIndex = rawSS.indexOf("#");
        const queryIndex = rawSS.indexOf("?");

        let payloadEnd = rawSS.length;

        if (fragmentIndex !== -1) {
          payloadEnd = Math.min(payloadEnd, fragmentIndex);
        }

        if (queryIndex !== -1) {
          payloadEnd = Math.min(payloadEnd, queryIndex);
        }

        const payload = rawSS.substring(0, payloadEnd).trim();

        if (payload) {
          const atIndex = payload.lastIndexOf("@");

          if (atIndex !== -1) {
            const encodedCredentials = payload.substring(0, atIndex);
            const target = payload.substring(atIndex + 1);

            const decodedCredentials = decodeBase64(encodedCredentials);

            if (decodedCredentials && decodedCredentials.includes(":")) {
              const colonIndex = decodedCredentials.indexOf(":");

              authMethod = decodedCredentials.substring(0, colonIndex);
              authPassword = decodedCredentials.substring(colonIndex + 1);

              const parsedServer = parseSSServerPort(target);

              server = parsedServer.server;
              port = parsedServer.port;
            }
          } else {
            const decodedPayload = decodeBase64(payload);

            if (decodedPayload && decodedPayload.includes("@")) {
              const decodedAtIndex = decodedPayload.indexOf("@");
              const credentials = decodedPayload.substring(0, decodedAtIndex);
              const target = decodedPayload.substring(decodedAtIndex + 1);

              const colonIndex = credentials.indexOf(":");

              if (colonIndex !== -1) {
                authMethod = credentials.substring(0, colonIndex);
                authPassword = credentials.substring(colonIndex + 1);
              }

              const parsedServer = parseSSServerPort(target);

              server = parsedServer.server;
              port = parsedServer.port;
            }
          }
        }
      }
    } catch {}

    if (params.plugin) {
      const pluginParts = params.plugin.split(";");
      plugin = pluginParts[0] || "";
      pluginOpts = pluginParts.slice(1).join(";") || "";

      const normalizedPlugin = plugin.trim().toLowerCase();
      const pluginOptions = {};

      pluginOpts.split(";").forEach(option => {
        const separatorIndex = option.indexOf("=");

        if (separatorIndex !== -1) {
          const key = option.substring(0, separatorIndex).trim().toLowerCase();
          const value = option.substring(separatorIndex + 1).trim().toLowerCase();

          if (key) {
            pluginOptions[key] = value;
          }
        }
      });

      if (
        normalizedPlugin === "v2ray-plugin" ||
        normalizedPlugin === "xray-plugin"
      ) {
        const mode = pluginOptions.mode || "";

        if (mode === "websocket" || mode === "ws") {
          transportType = "websocket";
        } else if (mode === "quic") {
          transportType = "quic";
        } else if (mode === "grpc") {
          transportType = "grpc";
        } else {
          transportType = "tcp";
        }
      } else if (
        normalizedPlugin === "obfs-local" ||
        normalizedPlugin === "simple-obfs"
      ) {
        transportType = "tcp";
      }
    }
  } else if (normalizedProtocol === "hysteria2") {
    transportType = "quic";

    try {
      user = decodeURIComponent(url.username || "");
    } catch {
      user = url.username || "";
    }

    server = url.hostname || "";

    if (url.port) {
      port = url.port;
    } else {
      port = "443";
    }
  } else if (normalizedProtocol === "vmess") {
    try {
      const data = decodeVmessBase64(link);

      if (data) {
        server = data.add || data.host || "";
        port = String(data.port || "443");
        user = data.id || "";

        uuidSupported = true;
        uuid = user;
        uuidValid = isValidUUID(uuid);

        if (data.tls === "tls") {
          tlsEnabled = true;
          securityType = "tls";
        }

        if (data.sni) {
          sni = data.sni;
          metadataSniPresent = true;
        }

        if (data.host) {
          host = data.host;
        }

        if (data.path) {
          path = data.path;
        }

        if (data.net) {
          transportType = String(data.net).toLowerCase();
        } else {
          transportType = "tcp";
        }

        if (data.fp) {
          fingerprint = data.fp;
          metadataFingerprintPresent = true;
        }

        if (data.alpn) {
          alpn = data.alpn;
          metadataAlpnPresent = true;
        }

        if (data.aid !== undefined) {
          vmessAid = String(data.aid);
        }

        if (data.scy) {
          vmessScy = data.scy;
        }

        if (data.type) {
          vmessType = data.type;
        }

        if (data.ps) {
          fragment = data.ps;
        }
      }
    } catch {}
  }

  if (
    normalizedProtocol === "vless" ||
    normalizedProtocol === "trojan" ||
    normalizedProtocol === "tuic"
  ) {
    if (params.security === "reality") {
      securityType = "reality";
      realityEnabled = true;
      tlsEnabled = true;
    } else if (params.security === "tls") {
      securityType = "tls";
      tlsEnabled = true;
    }

    if (params.sni) {
      sni = params.sni;
      metadataSniPresent = true;
    }

    if (params.fp || params.fingerprint) {
      fingerprint = params.fp || params.fingerprint;
      metadataFingerprintPresent = true;
    }

    if (params.alpn) {
      alpn = params.alpn;
      metadataAlpnPresent = true;
    }

    if (params.flow) {
      flow = params.flow;
    }

    if (params.encryption) {
      encryption = params.encryption;
    }

    if (params.cipherSuites) {
      cipherSuites = params.cipherSuites;
    }

    if (params.finalMask) {
      finalMask = params.finalMask;
    }

    if (params.pbk) {
      realityPublicKey = params.pbk.trim();
    } else if (params["public-key"]) {
      realityPublicKey = params["public-key"].trim();
    } else if (params.publicKey) {
      realityPublicKey = params.publicKey.trim();
    }

    if (params.sid) {
      realityShortId = params.sid.trim();
    } else if (params["short-id"]) {
      realityShortId = params["short-id"].trim();
    } else if (params.shortId) {
      realityShortId = params.shortId.trim();
    }

    if (params.type) {
      transportType = params.type.toLowerCase();
    }

    if (params.host) {
      host = params.host;
    }

    if (params.path) {
      path = params.path;
    }

    if (params.serviceName) {
      serviceName = params.serviceName;
    }

    if (params["service-name"]) {
      serviceName = params["service-name"];
    }

    if (params.headerType) {
      headerType = params.headerType;
    }

    if (params["header-type"]) {
      headerType = params["header-type"];
    }

    if (params.mode) {
      transportMode = params.mode;
    }

    if (params["xhttp-mode"]) {
      transportMode = params["xhttp-mode"];
    }
  }

  if (normalizedProtocol === "tuic") {
    if (params.congestion_control) {
      congestionControl = params.congestion_control;
    }

    if (params.udp_relay_mode) {
      udpRelayMode = params.udp_relay_mode;
    }
  }

  if (normalizedProtocol === "hysteria2") {
    if (params.sni) {
      sni = params.sni;
      metadataSniPresent = true;
    }

    if (params.alpn) {
      alpn = params.alpn;
      metadataAlpnPresent = true;
    }

    if (params.obfs) {
      obfs = params.obfs;
    }

    if (params["obfs-password"]) {
      obfsPassword = params["obfs-password"];
    }

    if (params.pinSHA256) {
      pinSHA256 = params.pinSHA256;
    }

    if (params.quic) {
      quic = params.quic;
    }

    if (params.fingerprint) {
      fingerprint = params.fingerprint;
      metadataFingerprintPresent = true;
    }
  }

  if (url.hash) {
    try {
      fragment = decodeURIComponent(
        url.hash.substring(1)
      );
    } catch {
      fragment = url.hash.substring(1);
    }
  }

  return {
    valid: true,
    protocol: normalizedProtocol,
    raw: link,
    server,
    port: port || "443",
    user,
    security: {
      type: securityType,
      tls: tlsEnabled,
      reality: realityEnabled,
      sni,
      fingerprint,
      alpn,
      flow,
      encryption,
      cipherSuites,
      finalMask,
      publicKey: realityPublicKey,
      shortId: realityShortId
    },
    transport: {
      type: transportType,
      host,
      path,
      serviceName,
      headerType,
      mode: transportMode
    },
    authentication: {
      method: authMethod,
      password: authPassword
    },
    options: {
      plugin,
      pluginOpts,
      obfs,
      obfsPassword,
      pinSHA256,
      congestionControl,
      udpRelayMode,
      quic
    },
    vmess: {
      aid: vmessAid,
      scy: vmessScy,
      type: vmessType
    },
    uuid: {
      value: uuid,
      supported: uuidSupported,
      valid: uuidValid
    },
    metadata: {
      sniPresent: metadataSniPresent,
      fingerprintPresent: metadataFingerprintPresent,
      alpnPresent: metadataAlpnPresent,
      tls: tlsEnabled,
      reality: realityEnabled,
      uuidPresent: uuidSupported && Boolean(uuid),
      uuidValid
    },
    fragment
  };
}

function modifyUrlQuery(raw, operations) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    return { success: false, link: raw, changes: [], warnings: ["Invalid URL structure"] };
  }

  const changes = [];
  const warnings = [];

  for (const key of operations.remove || []) {
    if (url.searchParams.has(key)) {
      url.searchParams.delete(key);
      changes.push({ action: "remove", parameter: key });
    }
  }

  for (const item of operations.add || []) {
    const { key, value } = item;
    if (!url.searchParams.has(key)) {
      url.searchParams.set(key, value);
      changes.push({ action: "add", parameter: key, value });
    }
  }

  for (const item of operations.set || []) {
    const { key, value } = item;
    const oldValue = url.searchParams.get(key);
    if (oldValue === null) {
      url.searchParams.set(key, value);
      changes.push({ action: "add", parameter: key, value });
    } else if (oldValue !== String(value)) {
      url.searchParams.set(key, value);
      changes.push({ action: "replace", parameter: key, oldValue, value });
    }
  }

  const link = url.toString();
  return { success: true, link, changes, warnings };
}

function processConfig(raw, settings = {}) {
  const parsed = parseConfig(raw);
  if (!parsed || !parsed.valid) {
    return { success: false, link: raw, changes: [], warnings: ["Invalid config"] };
  }

  const protocol = parsed.protocol;

  const operations = { add: [], set: [], remove: [] };
  const changes = [];
  const warnings = [];

  if (protocol === "vless") {
    if (settings.fp && !parsed.metadata.fingerprintPresent && parsed.security.type !== "reality") {
      operations.add.push({ key: "fp", value: settings.fp });
    }
    if (settings.replaceFp && parsed.security.type !== "reality") {
      operations.set.push({ key: "fp", value: settings.replaceFp });
    }
    if (settings.cipherSuites && parsed.security.type === "tls" && !parsed.security.cipherSuites) {
      operations.add.push({ key: "cipherSuites", value: settings.cipherSuites });
    }
    if (settings.finalMask && parsed.security.type === "tls" && !parsed.security.finalMask) {
      operations.add.push({ key: "finalMask", value: settings.finalMask });
    }
  } else if (protocol === "trojan") {
    if (settings.fp && !parsed.metadata.fingerprintPresent && parsed.security.tls) {
      operations.add.push({ key: "fp", value: settings.fp });
    }
    if (settings.replaceFp && parsed.security.tls) {
      operations.set.push({ key: "fp", value: settings.replaceFp });
    }
    if (settings.forceInsecure && parsed.security.tls) {
      operations.set.push({ key: "allowInsecure", value: "1" });
    }
  } else if (protocol === "hysteria2") {
    if (settings.obfs && !parsed.options.obfs) {
      operations.add.push({ key: "obfs", value: settings.obfs });
    }
    if (settings.sni) {
      operations.set.push({ key: "sni", value: settings.sni });
    }
    if (settings.quic) {
      operations.set.push({ key: "quic", value: settings.quic });
    }
  } else if (protocol === "tuic") {
    if (settings.sni) {
      operations.set.push({ key: "sni", value: settings.sni });
    }
    if (settings.congestionControl) {
      operations.set.push({ key: "congestion_control", value: settings.congestionControl });
    }
  } else if (protocol === "ss") {
    if (settings.plugin) {
      operations.set.push({ key: "plugin", value: settings.plugin });
    }
  } else if (protocol === "vmess") {
    const data = decodeVmessBase64(raw);
    if (!data) {
      return { success: false, link: raw, changes: [], warnings: ["Invalid VMess config"] };
    }
    if (settings.fp && data.fp !== settings.fp) {
      changes.push({
        action: data.fp ? "replace" : "add",
        parameter: "fp",
        oldValue: data.fp,
        value: settings.fp
      });
      data.fp = settings.fp;
    }
    if (settings.host && data.host !== settings.host) {
      changes.push({
        action: "replace",
        parameter: "host",
        oldValue: data.host,
        value: settings.host
      });
      data.host = settings.host;
    }
    if (settings.path && data.path !== settings.path) {
      changes.push({
        action: "replace",
        parameter: "path",
        oldValue: data.path,
        value: settings.path
      });
      data.path = settings.path;
    }
    if (settings.sni && data.sni !== settings.sni) {
      changes.push({
        action: "replace",
        parameter: "sni",
        oldValue: data.sni,
        value: settings.sni
      });
      data.sni = settings.sni;
    }
    const output = encodeVmessConfig(data);
    if (output) {
      return { success: true, link: output, changes, warnings: [] };
    }
    return { success: false, link: raw, changes, warnings: ["Failed to encode VMess"] };
  }

  if (protocol !== "vmess") {
    const result = modifyUrlQuery(raw, operations);
    if (result.success) {
      const validation = parseConfig(result.link);
      if (!validation || !validation.valid) {
        result.warnings.push("Post-modification validation failed");
      }
      return result;
    }
    return { success: false, link: raw, changes: [], warnings: ["Modification failed"] };
  }

  return { success: false, link: raw, changes: [], warnings: ["Unsupported protocol: " + protocol] };
}

function isIP(str) {
  if (typeof str !== "string") {
    return false;
  }

  const value = str.trim();

  const ipv4Pattern = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

  if (ipv4Pattern.test(value)) {
    const parts = value.split(".");

    for (const part of parts) {
      const num = Number(part);

      if (!Number.isInteger(num) || num < 0 || num > 255) {
        return false;
      }

      if (part.length > 1 && part.startsWith("0")) {
        return false;
      }
    }

    return true;
  }

  if (/^([0-9a-fA-F]*:){2,7}[0-9a-fA-F]*$/.test(value)) {
    return true;
  }

  return false;
}

function getCleanIPList(settings, params = null) {
  const value = params
    ? ConfigProcessor.getPriorityValue(settings, params, 'cleanip', 'cleanip')
    : (settings.cleanip || '');

  return (value || '')
    .split(',')
    .map(ip => ip.trim())
    .filter(Boolean);
}

class ConfigProcessor {
  static getPriorityValue(settings, params, settingKey, paramKey) {
    if (settings[settingKey] && settings[settingKey] !== 'none') {
      return settings[settingKey];
    }
    return params[paramKey] || undefined;
  }

  static getFinalServerAndSNI(settings, params, url) {
    const cleanipValue = ConfigProcessor.getPriorityValue(settings, params, 'cleanip', 'cleanip');
    const domainValue = ConfigProcessor.getPriorityValue(settings, params, 'domain', 'domain');
    const hostValue = ConfigProcessor.getPriorityValue(settings, params, 'domain', 'host') || domainValue;
    const sniValue = ConfigProcessor.getPriorityValue(settings, params, 'sni', 'sni');

    const cleanipList = (cleanipValue || '').split(',').map(ip => ip.trim()).filter(Boolean);
    const finalServer = cleanipList[0] || url.hostname;

    let finalSni = sniValue || domainValue || hostValue || params.sni || params.host || url.hostname;
    if (!finalSni || isIP(finalSni)) {
      finalSni = domainValue || hostValue || params.host || url.hostname || 'cloudflare.com';
    }

    return { finalServer, finalSni };
  }

  static extractValidConfigs(text, protocol = 'vless') {
    return text.split("\n").filter(line => {
      line = line.trim();
      const parsed = parseConfig(line);
      if (!parsed || !parsed.valid) return false;
      if (protocol === "all") return true;
      return parsed.protocol === protocol;
    });
  }

  static optimizeConfigs(configs, settings = {}) {
    const cleanValue = (value) => {
      if (value === undefined || value === null || value === '' || value === 'none') {
        return undefined;
      }
      return String(value).trim();
    };

    const createStats = (total, enabled = true) => ({
      total,
      optimized: 0,
      unchanged: enabled ? 0 : total,
      failed: 0,
      unsupported: 0,
      fallback: 0,
      output: enabled ? 0 : total,
      success: enabled ? 0 : total
    });

    if (!settings.optimizerEnabled) {
      return {
        validConfigs: configs,
        stats: createStats(configs.length, false)
      };
    }

    const result = {
      validConfigs: [],
      stats: createStats(configs.length)
    };

    const fingerprint = cleanValue(settings.fingerprint);
    const manualSni = cleanValue(settings.sni);
    const manualDomain = cleanValue(settings.domain);
    const path = cleanValue(settings.path);
    const obfs = cleanValue(settings.obfs);
    const plugin = cleanValue(settings.plugin);

    const domainPolicy = settings.domainPolicy === true || settings.domainPolicyEnabled === true;
    const autoDomain = settings.autoDomain === true;
    const forceSni = settings.forceSni !== false;
    const forceHost = settings.forceHost !== false;
    const replaceExisting = settings.replaceExisting !== false;

    const extractDomainFromConfig = (raw, protocol) => {
      if (!raw || !protocol) return undefined;
      try {
        const parsed = parseConfig(raw);
        if (!parsed || !parsed.valid) return undefined;

        if (protocol === 'vmess') {
          const data = decodeVmessBase64(raw);
          if (data) {
            const candidates = [data.host, data.sni, data.serverName, data.peer];
            for (const candidate of candidates) {
              const value = cleanValue(candidate);
              if (value && !isIP(value)) return value;
            }
          }
        }

        if (parsed.security.sni && !isIP(parsed.security.sni)) {
          return parsed.security.sni;
        }
        if (parsed.transport.host && !isIP(parsed.transport.host)) {
          return parsed.transport.host;
        }
        if (parsed.server && !isIP(parsed.server)) {
          return parsed.server;
        }
      } catch (e) {}
      return undefined;
    };

    const extractExistingValues = (raw, protocol) => {
      const values = { sni: undefined, host: undefined };
      try {
        const parsed = parseConfig(raw);
        if (parsed && parsed.valid) {
          values.sni = parsed.security.sni || undefined;
          values.host = parsed.transport.host || undefined;
          if (!values.host && !isIP(parsed.server)) {
            values.host = parsed.server;
          }
          return values;
        }
      } catch (e) {}
      return values;
    };

    const resolveDomainPolicy = (config, protocol, existing) => {
      const detectedDomain = autoDomain ? extractDomainFromConfig(config, protocol) : undefined;
      const policyDomain = domainPolicy ? (manualDomain || detectedDomain) : undefined;

      let effectiveSni = manualSni;
      let effectiveHost = manualDomain;

      if (policyDomain) {
        if (forceSni && (replaceExisting || !existing.sni)) {
          effectiveSni = policyDomain;
        }
        if (forceHost && (replaceExisting || !existing.host)) {
          effectiveHost = policyDomain;
        }
      } else if (!replaceExisting) {
        if (existing.sni) effectiveSni = undefined;
        if (existing.host) effectiveHost = undefined;
      }

      return { effectiveSni, effectiveHost };
    };

    const buildProtocolSettings = (protocol, config) => {
      const existing = extractExistingValues(config, protocol);
      const { effectiveSni, effectiveHost } = resolveDomainPolicy(config, protocol, existing);
      const protocolSettings = {};

      switch (protocol) {
        case 'vless':
          if (fingerprint) {
            protocolSettings.fp = fingerprint;
            protocolSettings.replaceFp = fingerprint;
          }
          if (effectiveSni) protocolSettings.sni = effectiveSni;
          break;
        case 'trojan':
          if (fingerprint) {
            protocolSettings.fp = fingerprint;
            protocolSettings.replaceFp = fingerprint;
          }
          protocolSettings.forceInsecure = false;
          if (effectiveSni) protocolSettings.sni = effectiveSni;
          break;
        case 'hysteria2':
          if (effectiveSni) protocolSettings.sni = effectiveSni;
          if (obfs) protocolSettings.obfs = obfs;
          break;
        case 'tuic':
          if (effectiveSni) protocolSettings.sni = effectiveSni;
          break;
        case 'shadowsocks':
          if (plugin) protocolSettings.plugin = plugin;
          break;
        case 'vmess':
          if (fingerprint) protocolSettings.fp = fingerprint;
          if (effectiveHost) protocolSettings.host = effectiveHost;
          if (effectiveSni) protocolSettings.sni = effectiveSni;
          if (path) protocolSettings.path = path;
          break;
        default:
          return undefined;
      }

      return { [protocol]: protocolSettings };
    };

    const isValidConfig = (link, protocol) => {
      if (!link || !protocol) return false;
      try {
        const parsed = parseConfig(link);
        return parsed && parsed.valid && parsed.protocol === protocol;
      } catch (e) {
        return false;
      }
    };

    const addFallback = (config, protocol) => {
      if (isValidConfig(config, protocol)) {
        result.validConfigs.push(config);
        result.stats.fallback++;
        return true;
      }
      result.stats.failed++;
      return false;
    };

    const processOne = (config) => {
      if (typeof config !== 'string' || !config.trim()) {
        result.stats.failed++;
        return;
      }

      try {
        const parsed = parseConfig(config);
        if (!parsed || !parsed.valid) {
          result.stats.unsupported++;
          return;
        }

        const originalProtocol = parsed.protocol;
        const protocolSettings = buildProtocolSettings(originalProtocol, config);

        if (!protocolSettings) {
          result.stats.unsupported++;
          return;
        }

        const optimized = processConfig(config, protocolSettings);

        if (!optimized || !optimized.success || !optimized.link) {
          const warnings = Array.isArray(optimized?.warnings) ? optimized.warnings : [];
          const unsupportedProtocol = warnings.some(warning =>
            typeof warning === 'string' && warning.toLowerCase().includes('unsupported protocol')
          );
          if (unsupportedProtocol) {
            result.stats.unsupported++;
            return;
          }
          addFallback(config, originalProtocol);
          return;
        }

        const optimizedParsed = parseConfig(optimized.link);
        if (!optimizedParsed || !optimizedParsed.valid) {
          addFallback(config, originalProtocol);
          return;
        }

        if (optimized.link === config) {
          result.validConfigs.push(config);
          result.stats.unchanged++;
        } else {
          result.validConfigs.push(optimized.link);
          result.stats.optimized++;
        }
      } catch (e) {
        try {
          const parsed = parseConfig(config);
          if (parsed && parsed.valid && buildProtocolSettings(parsed.protocol, config)) {
            addFallback(config, parsed.protocol);
          } else {
            result.stats.failed++;
          }
        } catch (fallbackError) {
          result.stats.failed++;
        }
      }
    };

    for (const config of configs) {
      processOne(config);
    }

    result.stats.output = result.validConfigs.length;
    result.stats.success = result.stats.optimized + result.stats.unchanged + result.stats.fallback;

    return result;
  }

  static mergeConfigsStrategies(configs, limit, strategy = 'random') {
    if (limit === "all") return configs;

    const limitNum = parseInt(limit);
    if (isNaN(limitNum) || limitNum <= 0) return configs;

    if (strategy === 'random') {
      const shuffled = shuffleArray(configs);
      return shuffled.slice(0, limitNum);
    }

    return configs.slice(0, limitNum);
  }
}

class SmartConfigMixer {
  static PROFILES = {
    vless: {
      sources: 4,
      required: ['server', 'port', 'user', 'network']
    },
    vmess: {
      sources: 4,
      required: ['server', 'port', 'user', 'network']
    },
    trojan: {
      sources: 4,
      required: ['server', 'port', 'user', 'network']
    },
    ss: {
      sources: 3,
      required: ['server', 'port', 'method', 'password']
    },
    hysteria2: {
      sources: 4,
      required: ['server', 'port', 'user']
    }
  };

  static SOURCE_NAMES = new Set([
    'telegram',
    'github',
    'mixed'
  ]);

  static VALID_FINGERPRINTS = new Set([
    'chrome',
    'firefox',
    'edge',
    'safari',
    '360',
    'qq',
    'ios',
    'android'
  ]);

  static VALID_NETWORKS = new Set([
    'tcp',
    'ws',
    'grpc',
    'http',
    'httpupgrade',
    'splithttp'
  ]);

  static normalizeSource(value) {
    const source = String(value || '')
      .trim()
      .toLowerCase();

    if (source === 'telegram') {
      return 'telegram';
    }

    if (source === 'github') {
      return 'github';
    }

    if (source === 'mixed') {
      return 'mixed';
    }

    return '';
  }

  static normalizeSources(value) {
    const values = Array.isArray(value)
      ? value
      : value
        ? [value]
        : [];

    const result = new Set();

    for (const value of values) {
      const source = this.normalizeSource(value);

      if (source === 'telegram' || source === 'github') {
        result.add(source);
      } else if (source === 'mixed') {
        result.add('telegram');
        result.add('github');
      }
    }

    return Array.from(result);
  }

  static getLineageFromSources(sources) {
    if (!Array.isArray(sources) || !sources.length) {
      return [];
    }

    const lineage = new Set();

    for (const source of sources) {
      const values = this.normalizeSources(
        source?.sources?.length
          ? source.sources
          : source?.source
      );

      for (const value of values) {
        lineage.add(value);
      }
    }

    if (!lineage.size) {
      return [];
    }

    return Array.from(lineage).sort();
  }

  static getLineageType(sources) {
    const lineage = this.getLineageFromSources(sources);

    if (
      lineage.length === 1 &&
      lineage[0] === 'telegram'
    ) {
      return 'telegram';
    }

    if (
      lineage.length === 1 &&
      lineage[0] === 'github'
    ) {
      return 'github';
    }

    if (
      lineage.includes('telegram') &&
      lineage.includes('github')
    ) {
      return 'mixed';
    }

    return '';
  }

  static applyLineage(config, sources) {
    if (!config || typeof config !== 'object') {
      return config;
    }

    const lineage = this.getLineageFromSources(sources);
    const type = this.getLineageType(sources);

    Object.defineProperty(config, 'sources', {
      value: lineage,
      enumerable: true,
      configurable: true,
      writable: true
    });

    Object.defineProperty(config, 'source', {
      value: type,
      enumerable: true,
      configurable: true,
      writable: true
    });

    return config;
  }

  static mix(configs, settings = {}) {
    const options = {
      maxCandidates: Infinity,
      removeDuplicates: settings.removeDuplicates !== false,
      preserveOriginals: settings.preserveOriginals === true,
      tag: settings.tag || 'Arista_Chain',
      source: this.normalizeSource(settings.source),
      sources: this.normalizeSources(settings.sources),
      sniRotationEnabled:
        settings.sniRotationEnabled !== false,
      sniRotationProbability:
        Number.isFinite(Number(settings.sniRotationProbability))
          ? Math.min(
              1,
              Math.max(
                0,
                Number(settings.sniRotationProbability)
              )
            )
          : 0.75,
      sniPopularityPower:
        Number.isFinite(Number(settings.sniPopularityPower))
          ? Math.max(
              0.1,
              Number(settings.sniPopularityPower)
            )
          : 1,
      sniKeepOriginalWeight:
        Number.isFinite(Number(settings.sniKeepOriginalWeight))
          ? Math.max(
              0,
              Number(settings.sniKeepOriginalWeight)
            )
          : 1.25,
      sniMaxPoolSize:
        Number.isFinite(Number(settings.sniMaxPoolSize))
          ? Math.max(
              1,
              Math.floor(
                Number(settings.sniMaxPoolSize)
              )
            )
          : 16,
      sniMinPopularity:
        Number.isFinite(Number(settings.sniMinPopularity))
          ? Math.max(
              1,
              Number(settings.sniMinPopularity)
            )
          : 1,
      ...settings
    };

    options.source =
      this.normalizeSource(options.source);

    options.sources =
      this.normalizeSources(options.sources);

    if (
      options.source === 'telegram' ||
      options.source === 'github'
    ) {
      options.sources = [options.source];
    }

    options.maxCandidates =
      Number.isFinite(Number(options.maxCandidates))
        ? Math.max(1, Math.floor(Number(options.maxCandidates)))
        : Infinity;

    const stats = {
      input: Array.isArray(configs) ? configs.length : 0,
      supported: 0,
      eligible: 0,
      groups: 0,
      candidates: 0,
      generated: 0,
      valid: 0,
      duplicates: 0,
      rejected: 0,
      sniPools: 0,
      sniEligible: 0,
      sniRotations: 0,
      sniUnchanged: 0,
      protocols: {}
    };

    if (!Array.isArray(configs) || configs.length < 2) {
      const originals = Array.isArray(configs)
        ? configs.filter(
            config =>
              typeof config === 'string' &&
              config.trim()
          )
        : [];

      return {
        configs: options.preserveOriginals
          ? this.deduplicate(originals)
          : originals,
        lineage: new Map(),
        stats
      };
    }

    const normalized = configs
      .map(config => {
        let normalizedConfig = null;

        if (
          config &&
          typeof config === 'object' &&
          !Array.isArray(config) &&
          (
            config.valid !== undefined ||
            config.security ||
            config.transport ||
            config.protocol
          )
        ) {
          normalizedConfig =
            this.fromParsedConfig(config);
        } else if (
          typeof config === 'string'
        ) {
          let parsed = null;

          try {
            parsed = parseConfig(config);
          } catch {
            parsed = null;
          }

          if (parsed && parsed.valid) {
            parsed.source = options.source;
            parsed.sources = options.sources;

            normalizedConfig =
              this.fromParsedConfig(parsed);
          }
        } else {
          normalizedConfig =
            this.normalizeInput(config);
        }

        if (!normalizedConfig) {
          return null;
        }

        if (
          (!normalizedConfig.sources ||
            !normalizedConfig.sources.length) &&
          options.sources.length
        ) {
          normalizedConfig.sources = [
            ...options.sources
          ];
        }

        if (
          (!normalizedConfig.sources ||
            !normalizedConfig.sources.length) &&
          options.source
        ) {
          normalizedConfig.sources = [
            options.source
          ];
        }

        if (
          normalizedConfig.sources &&
          normalizedConfig.sources.length
        ) {
          normalizedConfig.source =
            this.getLineageType([
              normalizedConfig
            ]);
        }

        return normalizedConfig;
      })
      .filter(Boolean);

    stats.supported = normalized.length;

    for (const config of normalized) {
      if (!stats.protocols[config.protocol]) {
        stats.protocols[config.protocol] = {
          input: 0,
          groups: 0,
          generated: 0,
          valid: 0
        };
      }

      stats.protocols[config.protocol].input++;
    }

    const eligible = normalized.filter(config =>
      this.isEligible(config)
    );

    stats.eligible = eligible.length;

    if (eligible.length < 2) {
      return {
        configs: options.preserveOriginals
          ? this.deduplicate(
              configs.filter(
                config =>
                  typeof config === 'string' &&
                  config.trim()
              )
            )
          : [],
        lineage: new Map(),
        stats
      };
    }

    const sniPools =
      options.sniRotationEnabled
        ? this.buildSNIPools(
            eligible,
            options
          )
        : new Map();

    options.sniPools = sniPools;

    stats.sniPools = sniPools.size;

    for (const pool of sniPools.values()) {
      stats.sniEligible += pool.entries.length;
    }

    const groups = this.groupByCompatibility(eligible);

    stats.groups = groups.length;

    const generated = [];
    const generatedLineage = new Map();

    for (const group of groups) {
      if (!group.length) {
        continue;
      }

      const protocol = group[0].protocol;

      if (!stats.protocols[protocol]) {
        stats.protocols[protocol] = {
          input: 0,
          groups: 0,
          generated: 0,
          valid: 0
        };
      }

      stats.protocols[protocol].groups++;

      const candidates =
        this.buildCandidates(
          group,
          options
        );

      stats.candidates += candidates.length;

      for (const candidate of candidates) {
        if (!this.validate(candidate)) {
          stats.rejected++;
          continue;
        }

        const config =
          this.build(
            candidate,
            options.tag
          );

        if (
          !config ||
          !this.validateOutput(config)
        ) {
          stats.rejected++;
          continue;
        }

        generated.push(config);

        generatedLineage.set(
          config,
          {
            source:
              candidate.source || '',
            sources:
              Array.isArray(candidate.sources)
                ? [...candidate.sources]
                : []
          }
        );

        stats.generated++;
        stats.protocols[protocol].generated++;
      }
    }

    let finalConfigs = generated;

    if (options.removeDuplicates) {
      const before = finalConfigs.length;

      finalConfigs =
        this.deduplicate(finalConfigs);

      stats.duplicates +=
        before - finalConfigs.length;
    }

    if (options.preserveOriginals) {
      const originals = configs.filter(
        config =>
          typeof config === 'string' &&
          config.trim()
      );

      const before = finalConfigs.length;

      finalConfigs = this.deduplicate([
        ...originals,
        ...finalConfigs
      ]);

      const duplicateCount =
        originals.length +
        before -
        finalConfigs.length;

      if (duplicateCount > 0) {
        stats.duplicates += duplicateCount;
      }
    }

    const lineage = new Map();

    for (const config of finalConfigs) {
      const metadata =
        generatedLineage.get(config);

      if (!metadata) {
        continue;
      }

      lineage.set(
        config,
        {
          source:
            metadata.source || '',
          sources:
            Array.isArray(metadata.sources)
              ? [...metadata.sources]
              : []
        }
      );
    }

    stats.valid = finalConfigs.length;

    for (const config of finalConfigs) {
      const protocol =
        this.detectOutputProtocol(config);

      if (!protocol) {
        continue;
      }

      if (!stats.protocols[protocol]) {
        stats.protocols[protocol] = {
          input: 0,
          groups: 0,
          generated: 0,
          valid: 0
        };
      }

      stats.protocols[protocol].valid++;
    }

    return {
      configs: finalConfigs,
      lineage,
      stats
    };
  }

  static fromParsedConfig(parsed) {
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      Array.isArray(parsed) ||
      parsed.valid === false
    ) {
      return null;
    }

    let protocol =
      String(
        parsed.protocol ||
        (
          parsed.type &&
          !parsed.transport &&
          typeof parsed.type === 'string'
            ? parsed.type
            : ''
        ) ||
        ''
      )
        .trim()
        .toLowerCase();

    const aliases = {
      shadowsocks: 'ss',
      hy2: 'hysteria2'
    };

    protocol = aliases[protocol] || protocol;

    if (!this.PROFILES[protocol]) {
      return null;
    }

    const transport =
      parsed.transport &&
      typeof parsed.transport === 'object'
        ? parsed.transport
        : {};

    const security =
      parsed.security &&
      typeof parsed.security === 'object'
        ? parsed.security
        : {};

    const authentication =
      parsed.authentication &&
      typeof parsed.authentication === 'object'
        ? parsed.authentication
        : {};

    const options =
      parsed.options &&
      typeof parsed.options === 'object'
        ? parsed.options
        : {};

    const uuid =
      parsed.uuid?.value ||
      parsed.user ||
      parsed.id ||
      '';

    let tls = '';

    if (
      security.reality === true ||
      String(security.type || '').toLowerCase() === 'reality' ||
      String(security.security || '').toLowerCase() === 'reality' ||
      String(parsed.securityType || '').toLowerCase() === 'reality'
    ) {
      tls = 'reality';
    } else if (
      security.tls === true ||
      String(security.type || '').toLowerCase() === 'tls' ||
      String(security.security || '').toLowerCase() === 'tls'
    ) {
      tls = 'tls';
    } else if (
      typeof parsed.tls === 'string'
    ) {
      tls = this.normalizeTLS(parsed.tls);
    }

    const network =
      String(
        transport.type ||
        transport.network ||
        (
          typeof parsed.network === 'string'
            ? parsed.network
            : ''
        ) ||
        parsed.net ||
        'tcp'
      )
        .trim()
        .toLowerCase();

    const alpn =
      Array.isArray(security.alpn)
        ? security.alpn.join(',')
        : Array.isArray(parsed.alpn)
          ? parsed.alpn.join(',')
          : (
              security.alpn ||
              parsed.alpn ||
              ''
            );

    const method =
      authentication.method ||
      parsed.method ||
      options.method ||
      '';

    const password =
      authentication.password ||
      parsed.password ||
      options.password ||
      '';

    const plugin =
      options.plugin ||
      parsed.plugin ||
      '';

    const pluginOpts =
      options.pluginOpts ||
      options.plugin_opts ||
      parsed.pluginOpts ||
      parsed.plugin_opts ||
      '';

    const obfs =
      options.obfs ||
      parsed.obfs ||
      '';

    const obfsPassword =
      options.obfsPassword ||
      options['obfs-password'] ||
      parsed.obfsPassword ||
      parsed['obfs-password'] ||
      '';

    const pinSHA256 =
      options.pinSHA256 ||
      options.pin_sha256 ||
      options['pinSHA256'] ||
      parsed.pinSHA256 ||
      parsed.pin_sha256 ||
      '';

    const publicKey =
      security.publicKey ||
      security.public_key ||
      parsed.publicKey ||
      parsed.public_key ||
      getValue(
        parsed,
        'pbk',
        'public-key'
      ) ||
      '';

    const shortId =
      security.shortId ||
      security.short_id ||
      parsed.shortId ||
      parsed.short_id ||
      getValue(
        parsed,
        'sid',
        'short-id'
      ) ||
      '';

    const allowInsecure =
      this.normalizeBoolean(
        parsed.allowInsecure ??
        parsed.allow_insecure ??
        security.allowInsecure ??
        security.allow_insecure ??
        options.allowInsecure ??
        options.allow_insecure ??
        parsed.skipCertVerify ??
        parsed['skip-cert-verify'] ??
        security.skipCertVerify ??
        security['skip-cert-verify'] ??
        options.skipCertVerify ??
        options['skip-cert-verify']
      );

    const result = {
      ...parsed,
      protocol,
      server:
        parsed.server ||
        parsed.hostname ||
        parsed.address ||
        '',
      port:
        parsed.port ||
        '',
      user: uuid,
      tls,
      network,
      sni:
        security.sni ||
        parsed.sni ||
        parsed.serverName ||
        '',
      host:
        transport.host ||
        parsed.host ||
        parsed.hostHeader ||
        '',
      path:
        transport.path ||
        parsed.path ||
        '',
      serviceName:
        transport.serviceName ||
        transport.service_name ||
        parsed.serviceName ||
        parsed.service_name ||
        '',
      fingerprint:
        security.fingerprint ||
        parsed.fingerprint ||
        parsed.fp ||
        '',
      flow:
        security.flow ||
        parsed.flow ||
        '',
      alpn,
      headerType:
        transport.headerType ||
        transport.header_type ||
        parsed.headerType ||
        parsed.header_type ||
        '',
      type:
        transport.type ||
        (
          typeof parsed.type === 'string' &&
          !this.PROFILES[
            String(parsed.type).toLowerCase()
          ]
            ? parsed.type
            : ''
        ),
      method,
      password,
      plugin,
      pluginOpts,
      obfs,
      obfsPassword,
      pinSHA256,
      publicKey,
      shortId,
      allowInsecure,
      source:
        this.normalizeSource(
          parsed.source
        ),
      sources:
        this.normalizeSources(
          parsed.sources?.length
            ? parsed.sources
            : parsed.source
        )
    };

    return this.normalizeInput(result);
  }

  static normalizeInput(config) {
    if (
      !config ||
      typeof config !== 'object' ||
      Array.isArray(config)
    ) {
      return null;
    }

    let protocol =
      String(
        config.protocol ||
        (
          config.type &&
          typeof config.type === 'string' &&
          this.PROFILES[
            config.type.trim().toLowerCase()
          ]
            ? config.type
            : ''
        ) ||
        ''
      )
        .trim()
        .toLowerCase();

    const aliases = {
      shadowsocks: 'ss',
      hy2: 'hysteria2'
    };

    protocol = aliases[protocol] || protocol;

    if (!this.PROFILES[protocol]) {
      return null;
    }

    const transport =
      config.transport &&
      typeof config.transport === 'object'
        ? config.transport
        : {};

    const security =
      config.security &&
      typeof config.security === 'object'
        ? config.security
        : {};

    const authentication =
      config.authentication &&
      typeof config.authentication === 'object'
        ? config.authentication
        : {};

    const options =
      config.options &&
      typeof config.options === 'object'
        ? config.options
        : {};

    const normalized = {
      ...config,
      protocol,
      server:
        String(
          config.server ||
          config.hostname ||
          config.address ||
          ''
        ).trim(),
      port:
        String(
          config.port ||
          ''
        ).trim(),
      user:
        String(
          config.user ||
          config.uuid?.value ||
          config.uuid ||
          config.id ||
          ''
        ).trim(),
      tls:
        this.normalizeTLS(
          config.tls ||
          config.securityType ||
          (
            typeof config.security === 'string'
              ? config.security
              : security.type
          ) ||
          security.security
        ),
      network:
        String(
          config.network ||
          config.net ||
          (
            typeof config.transport === 'string'
              ? config.transport
              : transport.type
          ) ||
          'tcp'
        )
          .trim()
          .toLowerCase(),
      sni:
        String(
          config.sni ||
          config.serverName ||
          security.sni ||
          ''
        ).trim(),
      host:
        String(
          config.host ||
          config.hostHeader ||
          transport.host ||
          ''
        ).trim(),
      path:
        String(
          config.path ||
          transport.path ||
          ''
        ).trim(),
      serviceName:
        String(
          config.serviceName ||
          config.service_name ||
          transport.serviceName ||
          transport.service_name ||
          ''
        ).trim(),
      fingerprint:
        String(
          config.fingerprint ||
          config.fp ||
          security.fingerprint ||
          ''
        ).trim().toLowerCase(),
      flow:
        String(
          config.flow ||
          security.flow ||
          ''
        ).trim(),
      alpn:
        Array.isArray(config.alpn)
          ? config.alpn.join(',')
          : Array.isArray(security.alpn)
            ? security.alpn.join(',')
            : String(
                config.alpn ||
                security.alpn ||
                ''
              ).trim(),
      headerType:
        String(
          config.headerType ||
          config.header_type ||
          transport.headerType ||
          transport.header_type ||
          ''
        ).trim(),
      type:
        String(
          config.transportType ||
          (
            typeof config.type === 'string' &&
            !this.PROFILES[
              config.type.trim().toLowerCase()
            ]
              ? config.type
              : ''
          ) ||
          transport.type ||
          ''
        ).trim(),
      method:
        String(
          config.method ||
          authentication.method ||
          options.method ||
          ''
        ).trim(),
      password:
        String(
          config.password ||
          authentication.password ||
          options.password ||
          ''
        ),
      plugin:
        String(
          config.plugin ||
          options.plugin ||
          ''
        ).trim(),
      pluginOpts:
        String(
          config.pluginOpts ||
          config.plugin_opts ||
          options.pluginOpts ||
          options.plugin_opts ||
          ''
        ).trim(),
      obfs:
        String(
          config.obfs ||
          options.obfs ||
          ''
        ).trim(),
      obfsPassword:
        String(
          config.obfsPassword ||
          config['obfs-password'] ||
          options.obfsPassword ||
          options['obfs-password'] ||
          ''
        ),
      pinSHA256:
        String(
          config.pinSHA256 ||
          config.pin_sha256 ||
          options.pinSHA256 ||
          options.pin_sha256 ||
          ''
        ).trim(),
      publicKey:
        String(
          config.publicKey ||
          config.public_key ||
          security.publicKey ||
          security.public_key ||
          config.pbk ||
          config['public-key'] ||
          ''
        ).trim(),
      shortId:
        String(
          config.shortId ||
          config.short_id ||
          security.shortId ||
          security.short_id ||
          config.sid ||
          config['short-id'] ||
          ''
        ).trim(),
      allowInsecure:
        this.normalizeBoolean(
          config.allowInsecure ??
          config.allow_insecure ??
          security.allowInsecure ??
          security.allow_insecure ??
          options.allowInsecure ??
          options.allow_insecure ??
          config.skipCertVerify ??
          config['skip-cert-verify'] ??
          security.skipCertVerify ??
          security['skip-cert-verify'] ??
          options.skipCertVerify ??
          options['skip-cert-verify']
        ),
      source:
        this.normalizeSource(
          config.source
        ),
      sources:
        this.normalizeSources(
          config.sources?.length
            ? config.sources
            : config.source
        )
    };

    if (
      normalized.fingerprint &&
      !this.isValidFingerprint(
        normalized.fingerprint
      )
    ) {
      normalized.fingerprint = 'chrome';
    }

    if (
      normalized.network === 'http'
    ) {
      normalized.network = 'tcp';
    }

    if (
      normalized.network === 'ws' ||
      normalized.network === 'httpupgrade' ||
      normalized.network === 'splithttp'
    ) {
      normalized.path =
        this.normalizePath(
          normalized.path || '/'
        );
    }

    return normalized;
  }

  static normalizeBoolean(value) {
    if (typeof value === 'boolean') {
      return value;
    }

    if (
      typeof value === 'number'
    ) {
      return value === 1;
    }

    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    const normalized =
      value
        .trim()
        .toLowerCase();

    return [
      '1',
      'true',
      'yes',
      'on',
      'enabled'
    ].includes(normalized);
  }

  static isEligible(config) {
    const profile =
      this.PROFILES[
        config.protocol
      ];

    if (!profile) {
      return false;
    }

    if (
      !profile.required.every(
        key => {
          const value =
            config[key];

          return (
            value !== undefined &&
            value !== null &&
            String(value).trim() !== ''
          );
        }
      )
    ) {
      return false;
    }

    if (
      !this.isValidServer(
        config.server
      )
    ) {
      return false;
    }

    if (
      !this.isValidPort(
        config.port
      )
    ) {
      return false;
    }

    switch (config.protocol) {
      case 'vless':
        return this.validateVLESS(config);

      case 'vmess':
        return this.validateVMess(config);

      case 'trojan':
        return this.validateTrojan(config);

      case 'ss':
        return this.validateSS(config);

      case 'hysteria2':
        return this.validateHysteria2(config);

      default:
        return false;
    }
  }

  static groupByCompatibility(configs) {
    const map = new Map();

    for (const config of configs) {
      const key =
        this.getCompatibilityKey(config);

      if (!key) {
        continue;
      }

      if (!map.has(key)) {
        map.set(key, []);
      }

      map.get(key).push(config);
    }

    return Array.from(
      map.values()
    ).filter(group => {
      const protocol =
        group[0]?.protocol;

      const sources =
        this.PROFILES[
          protocol
        ]?.sources;

      return (
        Number.isInteger(sources) &&
        group.length >= sources
      );
    });
  }

  static getCompatibilityKey(config) {
    if (
      !config ||
      !config.protocol
    ) {
      return null;
    }

    const protocol =
      String(config.protocol)
        .trim()
        .toLowerCase();

    const port =
      String(config.port || '').trim();

    const network =
      String(config.network || 'tcp')
        .trim()
        .toLowerCase();

    switch (protocol) {
      case 'vless': {
        const tlsType =
          this.getVLESSSecurityType(config);

        const flow =
          String(config.flow || '')
            .trim()
            .toLowerCase();

        const transportKey =
          this.getTransportCompatibilityKey(config);

        const securityKey =
          this.getSecurityCompatibilityKey(config);

        return [
          'vless',
          port,
          tlsType,
          flow,
          network,
          securityKey,
          transportKey
        ].join('|');
      }

      case 'vmess': {
        const tls =
          this.normalizeTLS(config.tls);

        const securityKey =
          this.getSecurityCompatibilityKey(config);

        const transportKey =
          this.getTransportCompatibilityKey(config);

        return [
          'vmess',
          port,
          network,
          tls,
          securityKey,
          transportKey
        ].join('|');
      }

      case 'trojan': {
        const securityKey =
          this.getSecurityCompatibilityKey(config);

        const transportKey =
          this.getTransportCompatibilityKey(config);

        return [
          'trojan',
          port,
          network,
          securityKey,
          transportKey
        ].join('|');
      }

      case 'ss':
        return [
          'ss',
          port,
          String(config.method || '')
            .trim()
            .toLowerCase(),
          String(config.plugin || '')
            .trim()
            .toLowerCase(),
          String(config.pluginOpts || '')
            .trim()
            .toLowerCase()
        ].join('|');

      case 'hysteria2':
        return [
          'hysteria2',
          port,
          String(config.sni || '')
            .trim()
            .toLowerCase(),
          String(config.obfs || '')
            .trim()
            .toLowerCase(),
          String(config.obfsPassword || '')
            .trim(),
          String(config.pinSHA256 || '')
            .trim()
        ].join('|');

      default:
        return null;
    }
  }

  static getSecurityCompatibilityKey(config) {
    if (!config) {
      return '';
    }

    const tls =
      this.normalizeTLS(config.tls);

    const rotatable =
      (
        config.allowInsecure === true &&
        tls === 'tls' &&
        ['vless', 'vmess', 'trojan'].includes(
          String(config.protocol || '').toLowerCase()
        )
      );

    const sniKey =
      rotatable
        ? '*'
        : String(config.sni || '')
            .trim()
            .toLowerCase();

    return [
      tls,
      sniKey,
      String(config.fingerprint || '')
        .trim()
        .toLowerCase(),
      String(config.alpn || '')
        .trim()
        .toLowerCase(),
      String(
        tls === 'reality'
          ? config.publicKey || ''
          : ''
      ).trim(),
      String(
        tls === 'reality'
          ? config.shortId || ''
          : ''
      ).trim().toLowerCase(),
      rotatable
        ? 'rotatable'
        : 'fixed'
    ].join(':');
  }

  static getTransportCompatibilityKey(config) {
    if (!config) {
      return '';
    }

    const network =
      String(config.network || 'tcp')
        .trim()
        .toLowerCase();

    switch (network) {
      case 'ws':
      case 'httpupgrade':
      case 'splithttp':
        return [
          network,
          String(config.host || '')
            .trim()
            .toLowerCase(),
          this.normalizePath(config.path || '/')
        ].join(':');

      case 'grpc':
        return [
          network,
          String(config.serviceName || '')
            .trim()
        ].join(':');

      case 'tcp':
        return [
          network,
          String(config.headerType || '')
            .trim()
            .toLowerCase()
        ].join(':');

      default:
        return network;
    }
  }

  static getVLESSSecurityType(config) {
    if (!config) {
      return 'none';
    }

    const tls =
      String(config.tls || '')
        .trim()
        .toLowerCase();

    if (tls === 'reality') {
      return 'reality';
    }

    if (tls === 'tls') {
      return 'tls';
    }

    return 'none';
  }

  static buildSNIPools(configs, settings = {}) {
    const pools = new Map();

    if (!Array.isArray(configs)) {
      return pools;
    }

    for (const config of configs) {
      if (
        !config ||
        !['vless', 'vmess', 'trojan'].includes(
          config.protocol
        )
      ) {
        continue;
      }

      if (
        config.allowInsecure !== true ||
        this.normalizeTLS(config.tls) !== 'tls'
      ) {
        continue;
      }

      if (
        !config.sni ||
        !this.isValidSNI(config.sni)
      ) {
        continue;
      }

      const poolKey =
        this.getSNIPoolKey(config);

      if (!poolKey) {
        continue;
      }

      if (!pools.has(poolKey)) {
        pools.set(poolKey, {
          key: poolKey,
          protocol: config.protocol,
          entries: new Map()
        });
      }

      const pool =
        pools.get(poolKey);

      const sni =
        config.sni
          .trim()
          .toLowerCase();

      if (!pool.entries.has(sni)) {
        pool.entries.set(sni, {
          sni,
          count: 0,
          score: 0
        });
      }

      const entry =
        pool.entries.get(sni);

      entry.count++;

      const popularity =
        this.getPopularityValue(config);

      entry.score += popularity;
    }

    const maxPoolSize =
      Number.isFinite(
        Number(settings.sniMaxPoolSize)
      )
        ? Math.max(
            1,
            Math.floor(
              Number(settings.sniMaxPoolSize)
            )
          )
        : 16;

    const minPopularity =
      Number.isFinite(
        Number(settings.sniMinPopularity)
      )
        ? Math.max(
            1,
            Number(settings.sniMinPopularity)
          )
        : 1;

    for (const [key, pool] of pools) {
      const entries =
        Array.from(
          pool.entries.values()
        )
        .filter(
          entry =>
            entry.score >= minPopularity
        )
        .sort(
          (a, b) =>
            b.score - a.score ||
            b.count - a.count
        )
        .slice(
          0,
          maxPoolSize
        );

      if (!entries.length) {
        pools.delete(key);
        continue;
      }

      pool.entries = entries;
    }

    return pools;
  }

  static getSNIPoolKey(config) {
    if (
      !config ||
      !['vless', 'vmess', 'trojan'].includes(
        config.protocol
      )
    ) {
      return null;
    }

    if (
      config.allowInsecure !== true ||
      this.normalizeTLS(config.tls) !== 'tls'
    ) {
      return null;
    }

    return [
      String(config.protocol)
        .trim()
        .toLowerCase(),
      String(config.port || '')
        .trim(),
      this.normalizeTLS(config.tls),
      String(config.network || 'tcp')
        .trim()
        .toLowerCase(),
      String(config.fingerprint || '')
        .trim()
        .toLowerCase(),
      String(config.alpn || '')
        .trim()
        .toLowerCase(),
      this.getTransportCompatibilityKey(config)
    ].join('|');
  }

  static getPopularityValue(config) {
    if (
      !config ||
      typeof config !== 'object'
    ) {
      return 1;
    }

    const values = [
      config.popularity,
      config.popularityScore,
      config.usageCount,
      config.usage,
      config.count,
      config.frequency,
      config.score
    ];

    for (const value of values) {
      const number =
        Number(value);

      if (
        Number.isFinite(number) &&
        number > 0
      ) {
        return number;
      }
    }

    return 1;
  }

  static applySmartSNI(
    candidate,
    sources,
    settings = {}
  ) {
    if (
      !candidate ||
      !Array.isArray(sources)
    ) {
      return candidate;
    }

    if (
      settings.sniRotationEnabled === false
    ) {
      return candidate;
    }

    if (
      !['vless', 'vmess', 'trojan'].includes(
        candidate.protocol
      )
    ) {
      return candidate;
    }

    if (
      candidate.allowInsecure !== true
    ) {
      return candidate;
    }

    if (
      this.normalizeTLS(candidate.tls) !== 'tls'
    ) {
      return candidate;
    }

    if (
      !candidate.sni ||
      !this.isValidSNI(candidate.sni)
    ) {
      return candidate;
    }

    const poolKey =
      this.getSNIPoolKey(candidate);

    if (!poolKey) {
      return candidate;
    }

    const pool =
      settings.sniPools?.get(poolKey);

    if (
      !pool ||
      !Array.isArray(pool.entries) ||
      pool.entries.length < 2
    ) {
      return candidate;
    }

    const probability =
      Number.isFinite(
        Number(settings.sniRotationProbability)
      )
        ? Math.min(
            1,
            Math.max(
              0,
              Number(settings.sniRotationProbability)
            )
          )
        : 0.75;

    if (
      Math.random() > probability
    ) {
      return candidate;
    }

    const selected =
      this.selectPopularSNI(
        pool.entries,
        candidate.sni,
        settings
      );

    if (
      !selected ||
      selected ===
        candidate.sni.trim().toLowerCase()
    ) {
      return candidate;
    }

    candidate.sni =
      selected;

    return candidate;
  }

  static selectPopularSNI(
    entries,
    currentSNI = '',
    settings = {}
  ) {
    if (
      !Array.isArray(entries) ||
      !entries.length
    ) {
      return null;
    }

    const current =
      String(currentSNI || '')
        .trim()
        .toLowerCase();

    const power =
      Number.isFinite(
        Number(settings.sniPopularityPower)
      )
        ? Math.max(
            0.1,
            Number(settings.sniPopularityPower)
          )
        : 1;

    const keepOriginalWeight =
      Number.isFinite(
        Number(settings.sniKeepOriginalWeight)
      )
        ? Math.max(
            0,
            Number(settings.sniKeepOriginalWeight)
          )
        : 1.25;

    const candidates =
      entries
        .filter(
          entry =>
            entry &&
            entry.sni &&
            this.isValidSNI(entry.sni)
        )
        .map(entry => {
          const score =
            Math.max(
              0.0001,
              Number(entry.score) ||
              Number(entry.count) ||
              1
            );

          let weight =
            Math.pow(
              score,
              power
            );

          if (
            entry.sni.toLowerCase() === current
          ) {
            weight *=
              keepOriginalWeight;
          }

          return {
            sni:
              entry.sni
                .trim()
                .toLowerCase(),
            weight
          };
        });

    if (!candidates.length) {
      return null;
    }

    const total =
      candidates.reduce(
        (sum, entry) =>
          sum + entry.weight,
        0
      );

    let random =
      Math.random() * total;

    for (const entry of candidates) {
      random -= entry.weight;

      if (random <= 0) {
        return entry.sni;
      }
    }

    return candidates[
      candidates.length - 1
    ].sni;
  }

  static buildCandidates(group, settings = {}) {
    if (
      !Array.isArray(group) ||
      group.length < 2
    ) {
      return [];
    }

    const protocol =
      group[0]?.protocol;

    const requiredSources =
      this.PROFILES[
        protocol
      ]?.sources;

    if (
      !requiredSources ||
      group.length < requiredSources
    ) {
      return [];
    }

    const maxCandidates =
      Number.isFinite(
        Number(settings.maxCandidates)
      )
        ? Math.max(
            1,
            Math.floor(
              Number(settings.maxCandidates)
            )
          )
        : Infinity;

    const shuffled =
      this.weightedShuffle(group);

    const candidates = [];

    if (
      protocol === 'vmess' ||
      protocol === 'trojan'
    ) {
      const count =
        Math.min(
          shuffled.length,
          maxCandidates
        );

      for (
        let i = 0;
        i < count;
        i++
      ) {
        const sources =
          this.selectSources(
            shuffled,
            i,
            requiredSources
          );

        if (
          sources.length !== requiredSources
        ) {
          continue;
        }

        let candidate =
          this.combineSources(sources);

        if (candidate) {
          candidate =
            this.applySmartSNI(
              candidate,
              sources,
              settings
            );
        }

        if (
          candidate &&
          this.validate(candidate)
        ) {
          candidates.push(candidate);
        }
      }

      return this.deduplicateCandidates(candidates);
    }

    const combinations =
      this.generateSourceSets(
        shuffled,
        requiredSources,
        maxCandidates
      );

    for (const sources of combinations) {
      let candidate =
        this.combineSources(sources);

      if (candidate) {
        candidate =
          this.applySmartSNI(
            candidate,
            sources,
            settings
          );
      }

      if (
        candidate &&
        this.validate(candidate)
      ) {
        candidates.push(candidate);
      }
    }

    return this.deduplicateCandidates(candidates);
  }

  static selectSources(group, index, count) {
    if (
      !Array.isArray(group) ||
      group.length < count
    ) {
      return [];
    }

    const result = [];
    const used = new Set();

    const add = position => {
      if (
        position >= 0 &&
        position < group.length &&
        !used.has(position)
      ) {
        used.add(position);
        result.push(group[position]);
      }
    };

    add(index);

    for (let offset = 1; result.length < count; offset++) {
      add(index + offset);

      if (result.length >= count) {
        break;
      }

      add(index - offset);
    }

    return result;
  }

  static generateSourceSets(
    group,
    requiredSources,
    maxCandidates
  ) {
    if (
      !Array.isArray(group) ||
      group.length < requiredSources
    ) {
      return [];
    }

    const result = [];
    const seen = new Set();

    const add = sources => {
      if (
        result.length >= maxCandidates ||
        !Array.isArray(sources) ||
        sources.length !== requiredSources
      ) {
        return;
      }

      const key =
        sources
          .map(source => this.getSourceIdentity(source))
          .join('|');

      if (seen.has(key)) {
        return;
      }

      seen.add(key);
      result.push(sources);
    };

    const limit =
      Math.min(
        group.length,
        Number.isFinite(maxCandidates)
          ? Math.max(
              requiredSources,
              maxCandidates * requiredSources
            )
          : group.length
      );

    for (
      let i = 0;
      i + requiredSources <= limit &&
      result.length < maxCandidates;
      i++
    ) {
      add(
        group.slice(
          i,
          i + requiredSources
        )
      );
    }

    if (
      result.length < maxCandidates &&
      group.length > requiredSources
    ) {
      const attempts =
        Math.min(
          maxCandidates * 3,
          group.length * group.length
        );

      for (
        let i = 0;
        i < attempts &&
        result.length < maxCandidates;
        i++
      ) {
        const sources = [];
        const used = new Set();

        while (
          sources.length < requiredSources
        ) {
          const index =
            Math.floor(
              Math.random() *
              group.length
            );

          if (used.has(index)) {
            continue;
          }

          used.add(index);
          sources.push(group[index]);
        }

        add(sources);
      }
    }

    return result;
  }

  static getSourceIdentity(source) {
    if (!source || typeof source !== 'object') {
      return '';
    }

    return [
      source.protocol || '',
      source.server || '',
      source.port || '',
      source.user || '',
      source.method || '',
      source.password || '',
      source.publicKey || '',
      source.shortId || '',
      source.network || '',
      source.path || '',
      source.host || '',
      source.serviceName || '',
      source.sni || '',
      source.obfs || '',
      source.obfsPassword || '',
      source.pinSHA256 || '',
      source.allowInsecure ? '1' : '0'
    ].join(':');
  }

  static deduplicateCandidates(candidates) {
    const seen =
      new Set();

    const result = [];

    for (const candidate of candidates) {
      if (!candidate) {
        continue;
      }

      const key =
        JSON.stringify(candidate);

      if (seen.has(key)) {
        continue;
      }

      seen.add(key);
      result.push(candidate);
    }

    return result;
  }

  static combineSources(sources) {
    if (
      !Array.isArray(sources) ||
      !sources.length
    ) {
      return null;
    }

    const protocol =
      sources[0]?.protocol;

    const requiredSources =
      this.PROFILES[
        protocol
      ]?.sources;

    if (
      !requiredSources ||
      sources.length !== requiredSources
    ) {
      return null;
    }

    if (
      sources.some(
        source =>
          !source ||
          source.protocol !== protocol
      )
    ) {
      return null;
    }

    const ports =
      new Set(
        sources.map(
          source =>
            String(source.port)
        )
      );

    if (ports.size !== 1) {
      return null;
    }

    const compatibility =
      new Set(
        sources.map(
          source =>
            this.getCompatibilityKey(source)
        )
      );

    if (compatibility.size !== 1) {
      return null;
    }

    let result = null;

    switch (protocol) {
      case 'vless':
        result = this.combineVLESS(sources);
        break;

      case 'vmess':
        result = this.combineVMess(sources);
        break;

      case 'trojan':
        result = this.combineTrojan(sources);
        break;

      case 'ss':
        result = this.combineSS(sources);
        break;

      case 'hysteria2':
        result = this.combineHysteria2(sources);
        break;

      default:
        return null;
    }

    if (!result) {
      return null;
    }

    return this.applyLineage(
      result,
      sources
    );
  }

  static combineVLESS(sources) {
    if (
      !Array.isArray(sources) ||
      sources.length !== 4
    ) {
      return null;
    }

    const endpoint = sources[0];
    const identity = sources[1];
    const security = sources[2];
    const transport = sources[3];

    if (
      !endpoint?.server ||
      !endpoint?.port ||
      !identity?.user ||
      !security ||
      !transport?.network
    ) {
      return null;
    }

    const securityTypes =
      sources.map(
        source =>
          this.getVLESSSecurityType(source)
      );

    if (
      new Set(securityTypes).size !== 1
    ) {
      return null;
    }

    const networks =
      sources.map(
        source =>
          String(
            source.network || 'tcp'
          )
            .trim()
            .toLowerCase()
      );

    if (
      new Set(networks).size !== 1
    ) {
      return null;
    }

    const flows =
      sources.map(
        source =>
          String(
            source.flow || ''
          )
            .trim()
            .toLowerCase()
      );

    if (
      new Set(flows).size !== 1
    ) {
      return null;
    }

    const allowInsecureValues =
      sources.map(
        source =>
          source.allowInsecure === true
      );

    if (
      new Set(allowInsecureValues).size !== 1
    ) {
      return null;
    }

    const tlsType =
      securityTypes[0];

    const network =
      networks[0];

    const result = {
      protocol: 'vless',
      server: endpoint.server,
      port: endpoint.port,
      user: identity.user,
      tls:
        tlsType === 'none'
          ? ''
          : tlsType,
      sni: security.sni || '',
      fingerprint:
        security.fingerprint || 'chrome',
      flow: security.flow || '',
      alpn: security.alpn || '',
      publicKey:
        security.publicKey || '',
      shortId:
        security.shortId || '',
      allowInsecure:
        security.allowInsecure === true,
      ...this.extractTransport(transport)
    };

    if (
      result.network !== network
    ) {
      return null;
    }

    if (
      tlsType === 'reality'
    ) {
      if (
        !this.isValidRealityPublicKey(
          result.publicKey
        )
      ) {
        return null;
      }

      if (
        result.shortId &&
        !this.isValidRealityShortId(
          result.shortId
        )
      ) {
        return null;
      }

      if (
        !result.sni ||
        !this.isValidSNI(result.sni)
      ) {
        return null;
      }
    }

    if (
      tlsType === 'tls' &&
      result.sni &&
      !this.isValidSNI(result.sni)
    ) {
      return null;
    }

    return result;
  }

  static combineVMess(sources) {
    if (
      !Array.isArray(sources) ||
      sources.length !== 4
    ) {
      return null;
    }

    const endpoint = sources[0];
    const identity = sources[1];
    const security = sources[2];
    const transport = sources[3];

    if (
      !endpoint?.server ||
      !endpoint?.port ||
      !identity?.user ||
      !this.isValidUUID(identity.user)
    ) {
      return null;
    }

    const allowInsecureValues =
      sources.map(
        source =>
          source.allowInsecure === true
      );

    if (
      new Set(allowInsecureValues).size !== 1
    ) {
      return null;
    }

    const result = {
      protocol: 'vmess',
      server: endpoint.server,
      port: endpoint.port,
      user: identity.user,
      tls:
        this.normalizeTLS(
          security?.tls ||
          endpoint?.tls ||
          ''
        ) === 'tls'
          ? 'tls'
          : '',
      sni:
        security?.sni ||
        endpoint?.sni ||
        '',
      fingerprint:
        security?.fingerprint ||
        endpoint?.fingerprint ||
        'chrome',
      alpn:
        security?.alpn ||
        endpoint?.alpn ||
        '',
      network:
        transport?.network ||
        endpoint?.network ||
        'tcp',
      type:
        transport?.type ||
        endpoint?.type ||
        'none',
      host:
        transport?.host ||
        endpoint?.host ||
        '',
      path:
        transport?.path ||
        endpoint?.path ||
        '',
      serviceName:
        transport?.serviceName ||
        endpoint?.serviceName ||
        '',
      headerType:
        transport?.headerType ||
        endpoint?.headerType ||
        '',
      allowInsecure:
        security?.allowInsecure === true
    };

    if (
      result.network === 'grpc' &&
      result.serviceName
    ) {
      result.path = result.path || result.serviceName;
    }

    if (
      !this.validateVMess(result)
    ) {
      return null;
    }

    return result;
  }

  static combineTrojan(sources) {
    if (
      !Array.isArray(sources) ||
      sources.length !== 4
    ) {
      return null;
    }

    const endpoint = sources[0];
    const identity = sources[1];
    const security = sources[2];
    const transport = sources[3];

    if (
      !endpoint?.server ||
      !endpoint?.port ||
      !identity?.user
    ) {
      return null;
    }

    const allowInsecureValues =
      sources.map(
        source =>
          source.allowInsecure === true
      );

    if (
      new Set(allowInsecureValues).size !== 1
    ) {
      return null;
    }

    const result = {
      protocol: 'trojan',
      server: endpoint.server,
      port: endpoint.port,
      user: identity.user,
      tls: 'tls',
      sni:
        security?.sni ||
        endpoint?.sni ||
        '',
      fingerprint:
        security?.fingerprint ||
        endpoint?.fingerprint ||
        'chrome',
      alpn:
        security?.alpn ||
        endpoint?.alpn ||
        '',
      network:
        transport?.network ||
        endpoint?.network ||
        'tcp',
      host:
        transport?.host ||
        endpoint?.host ||
        '',
      path:
        transport?.path ||
        endpoint?.path ||
        '',
      serviceName:
        transport?.serviceName ||
        endpoint?.serviceName ||
        '',
      headerType:
        transport?.headerType ||
        endpoint?.headerType ||
        '',
      allowInsecure:
        security?.allowInsecure === true
    };

    if (
      !this.validateTrojan(result)
    ) {
      return null;
    }

    return result;
  }

  static combineSS(sources) {
    if (
      !Array.isArray(sources) ||
      sources.length !== 3
    ) {
      return null;
    }

    const endpoint = sources[0];
    const credentials = sources[1];
    const options = sources[2];

    if (
      !endpoint?.server ||
      !endpoint?.port ||
      !credentials?.method ||
      !credentials?.password
    ) {
      return null;
    }

    const result = {
      protocol: 'ss',
      server: endpoint.server,
      port: endpoint.port,
      method: credentials.method,
      password: credentials.password,
      plugin:
        options?.plugin ||
        credentials?.plugin ||
        endpoint?.plugin ||
        '',
      pluginOpts:
        options?.pluginOpts ||
        credentials?.pluginOpts ||
        endpoint?.pluginOpts ||
        ''
    };

    return this.validateSS(result)
      ? result
      : null;
  }

  static combineHysteria2(sources) {
    if (
      !Array.isArray(sources) ||
      sources.length !== 4
    ) {
      return null;
    }

    const endpoint = sources[0];
    const authentication = sources[1];
    const security = sources[2];
    const obfs = sources[3];

    if (
      !endpoint?.server ||
      !endpoint?.port ||
      !authentication?.user
    ) {
      return null;
    }

    const result = {
      protocol: 'hysteria2',
      server: endpoint.server,
      port: endpoint.port,
      user: authentication.user,
      sni:
        security?.sni ||
        authentication?.sni ||
        endpoint?.sni ||
        '',
      pinSHA256:
        security?.pinSHA256 ||
        authentication?.pinSHA256 ||
        endpoint?.pinSHA256 ||
        '',
      obfs:
        obfs?.obfs ||
        security?.obfs ||
        endpoint?.obfs ||
        '',
      obfsPassword:
        obfs?.obfsPassword ||
        security?.obfsPassword ||
        endpoint?.obfsPassword ||
        ''
    };

    return this.validateHysteria2(result)
      ? result
      : null;
  }

  static extractTransport(source) {
    const network =
      String(
        source?.network ||
        source?.type ||
        'tcp'
      )
        .trim()
        .toLowerCase();

    const transport = {
      network
    };

    switch (network) {
      case 'ws':
      case 'httpupgrade':
      case 'splithttp':
        transport.host =
          source?.host || '';
        transport.path =
          this.normalizePath(
            source?.path || '/'
          );
        break;

      case 'grpc':
        transport.serviceName =
          source?.serviceName || '';
        break;

      case 'tcp':
        transport.headerType =
          source?.headerType || '';
        break;
    }

    return transport;
  }

  static validate(config) {
    if (
      !config ||
      !config.protocol ||
      !this.isValidServer(config.server) ||
      !this.isValidPort(config.port)
    ) {
      return false;
    }

    switch (config.protocol) {
      case 'vless':
        return this.validateVLESS(config);

      case 'vmess':
        return this.validateVMess(config);

      case 'trojan':
        return this.validateTrojan(config);

      case 'ss':
        return this.validateSS(config);

      case 'hysteria2':
        return this.validateHysteria2(config);

      default:
        return false;
    }
  }

  static validateVLESS(config) {
    if (
      !this.isValidUUID(
        config.user
      )
    ) {
      return false;
    }

    if (
      !this.isValidNetwork(
        config.network
      )
    ) {
      return false;
    }

    if (
      config.tls &&
      !['tls', 'reality'].includes(
        config.tls
      )
    ) {
      return false;
    }

    if (
      config.fingerprint &&
      !this.isValidFingerprint(
        config.fingerprint
      )
    ) {
      return false;
    }

    if (
      config.sni &&
      !this.isValidSNI(
        config.sni
      )
    ) {
      return false;
    }

    if (
      config.tls === 'reality'
    ) {
      if (
        !this.isValidRealityPublicKey(
          config.publicKey
        )
      ) {
        return false;
      }

      if (
        config.shortId &&
        !this.isValidRealityShortId(
          config.shortId
        )
      ) {
        return false;
      }

      if (
        !config.sni ||
        !this.isValidSNI(config.sni)
      ) {
        return false;
      }
    }

    if (
      config.network === 'ws' ||
      config.network === 'httpupgrade' ||
      config.network === 'splithttp'
    ) {
      if (
        !config.path ||
        !this.isValidPath(
          config.path
        )
      ) {
        return false;
      }

      if (
        config.host &&
        !this.isValidHostname(
          config.host
        )
      ) {
        return false;
      }
    }

    if (
      config.network === 'grpc' &&
      !config.serviceName
    ) {
      return false;
    }

    return true;
  }

  static validateVMess(config) {
    if (
      !config.user ||
      !this.isValidUUID(config.user)
    ) {
      return false;
    }

    if (
      !this.isValidNetwork(
        config.network
      )
    ) {
      return false;
    }

    if (
      config.tls &&
      config.tls !== 'tls'
    ) {
      return false;
    }

    if (
      config.fingerprint &&
      !this.isValidFingerprint(
        config.fingerprint
      )
    ) {
      return false;
    }

    if (
      config.sni &&
      !this.isValidSNI(
        config.sni
      )
    ) {
      return false;
    }

    if (
      config.network === 'ws' ||
      config.network === 'httpupgrade' ||
      config.network === 'splithttp'
    ) {
      if (
        !config.path ||
        !this.isValidPath(
          config.path
        )
      ) {
        return false;
      }

      if (
        config.host &&
        !this.isValidHostname(
          config.host
        )
      ) {
        return false;
      }
    }

    if (
      config.network === 'grpc' &&
      !config.serviceName
    ) {
      return false;
    }

    return true;
  }

  static validateTrojan(config) {
    if (
      !config.user ||
      !this.isValidNetwork(
        config.network
      )
    ) {
      return false;
    }

    if (
      config.tls &&
      config.tls !== 'tls'
    ) {
      return false;
    }

    if (
      config.fingerprint &&
      !this.isValidFingerprint(
        config.fingerprint
      )
    ) {
      return false;
    }

    if (
      config.sni &&
      !this.isValidSNI(
        config.sni
      )
    ) {
      return false;
    }

    if (
      config.network === 'ws' ||
      config.network === 'httpupgrade' ||
      config.network === 'splithttp'
    ) {
      if (
        !config.path ||
        !this.isValidPath(
          config.path
        )
      ) {
        return false;
      }

      if (
        config.host &&
        !this.isValidHostname(
          config.host
        )
      ) {
        return false;
      }
    }

    if (
      config.network === 'grpc' &&
      !config.serviceName
    ) {
      return false;
    }

    return true;
  }

  static validateSS(config) {
    if (
      !config.method ||
      !config.password
    ) {
      return false;
    }

    return true;
  }

  static validateHysteria2(config) {
    if (!config.user) {
      return false;
    }

    if (
      config.sni &&
      !this.isValidSNI(
        config.sni
      )
    ) {
      return false;
    }

    if (
      config.obfs &&
      !['salamander'].includes(
        config.obfs.toLowerCase()
      )
    ) {
      return false;
    }

    return true;
  }

  static validateOutput(config) {
    if (
      !config ||
      typeof config !== 'string'
    ) {
      return false;
    }

    const protocol =
      this.detectOutputProtocol(
        config
      );

    if (!protocol) {
      return false;
    }

    if (
      typeof parseConfig !== 'function'
    ) {
      return true;
    }

    try {
      const parsed =
        parseConfig(config);

      return Boolean(
        parsed &&
        parsed.valid !== false
      );
    } catch {
      return false;
    }
  }

  static build(config, tag = 'Arista_Chain') {
    try {
      switch (config.protocol) {
        case 'vless':
          return this.buildVLESS(config, tag);

        case 'vmess':
          return this.buildVMess(config, tag);

        case 'trojan':
          return this.buildTrojan(config, tag);

        case 'ss':
          return this.buildSS(config, tag);

        case 'hysteria2':
          return this.buildHysteria2(config, tag);

        default:
          return null;
      }
    } catch {
      return null;
    }
  }

  static buildVLESS(c, tag = 'Arista_Chain') {
    const params =
      new URLSearchParams();

    params.set(
      'type',
      c.network || 'tcp'
    );

    if (c.tls) {
      params.set(
        'security',
        c.tls
      );
    }

    if (c.sni) {
      params.set(
        'sni',
        c.sni
      );
    }

    if (c.fingerprint) {
      params.set(
        'fp',
        this.isValidFingerprint(
          c.fingerprint
        )
          ? c.fingerprint
          : 'chrome'
      );
    }

    if (c.flow) {
      params.set(
        'flow',
        c.flow
      );
    }

    if (c.alpn) {
      params.set(
        'alpn',
        c.alpn
      );
    }

    if (
      c.allowInsecure === true &&
      c.tls === 'tls'
    ) {
      params.set(
        'allowInsecure',
        '1'
      );
    }

    if (c.tls === 'reality') {
      if (
        !this.isValidRealityPublicKey(
          c.publicKey
        )
      ) {
        return null;
      }

      params.set(
        'pbk',
        c.publicKey.trim()
      );

      if (
        c.shortId &&
        !this.isValidRealityShortId(
          c.shortId
        )
      ) {
        return null;
      }

      if (c.shortId) {
        params.set(
          'sid',
          c.shortId
            .trim()
            .toLowerCase()
        );
      }
    }

    if (
      c.network === 'ws' ||
      c.network === 'httpupgrade' ||
      c.network === 'splithttp'
    ) {
      const path =
        this.normalizePath(
          c.path || '/'
        );

      if (
        !path ||
        !this.isValidPath(path)
      ) {
        return null;
      }

      params.set(
        'path',
        path
      );

      if (c.host) {
        if (
          !this.isValidHostname(
            c.host
          )
        ) {
          return null;
        }

        params.set(
          'host',
          c.host
        );
      }
    }

    if (
      c.network === 'grpc' &&
      c.serviceName
    ) {
      params.set(
        'serviceName',
        c.serviceName
      );
    }

    if (
      c.network === 'tcp' &&
      c.headerType
    ) {
      params.set(
        'headerType',
        c.headerType
      );
    }

    const query = params.toString();

    return (
      `vless://${encodeURIComponent(
        c.user
      )}@${c.server}:${c.port}` +
      (query ? `?${query}` : '') +
      (tag ? `#${encodeURIComponent(String(tag))}` : '')
    );
  }

  static buildVMess(c, tag = 'Arista_Chain') {
    const obj = {
      v: '2',
      ps: tag,
      add: c.server,
      port: c.port,
      id: c.user,
      aid: '0',
      scy: 'auto',
      net: c.network || 'tcp',
      type: c.type || 'none',
      host: c.host || '',
      path: c.path || '',
      tls:
        c.tls === 'tls'
          ? 'tls'
          : '',
      sni: c.sni || '',
      fp:
        this.isValidFingerprint(
          c.fingerprint
        )
          ? c.fingerprint
          : 'chrome'
    };

    if (c.alpn) {
      obj.alpn = c.alpn;
    }

    if (
      c.allowInsecure === true &&
      c.tls === 'tls'
    ) {
      obj.allowInsecure = true;
    }

    if (
      c.network === 'grpc' &&
      c.serviceName
    ) {
      obj.path = c.serviceName;
    }

    return (
      `vmess://${this.base64Encode(
        JSON.stringify(obj)
      )}`
    );
  }

  static buildTrojan(c, tag = 'Arista_Chain') {
    const params =
      new URLSearchParams();

    params.set(
      'security',
      'tls'
    );

    params.set(
      'type',
      c.network || 'tcp'
    );

    if (c.sni) {
      params.set(
        'sni',
        c.sni
      );
    }

    if (c.fingerprint) {
      params.set(
        'fp',
        this.isValidFingerprint(
          c.fingerprint
        )
          ? c.fingerprint
          : 'chrome'
      );
    }

    if (c.alpn) {
      params.set(
        'alpn',
        c.alpn
      );
    }

    if (
      c.allowInsecure === true
    ) {
      params.set(
        'allowInsecure',
        '1'
      );
    }

    if (
      c.network === 'ws' ||
      c.network === 'httpupgrade' ||
      c.network === 'splithttp'
    ) {
      const path =
        this.normalizePath(
          c.path || '/'
        );

      if (
        !path ||
        !this.isValidPath(path)
      ) {
        return null;
      }

      params.set(
        'path',
        path
      );

      if (c.host) {
        if (
          !this.isValidHostname(
            c.host
          )
        ) {
          return null;
        }

        params.set(
          'host',
          c.host
        );
      }
    }

    if (
      c.network === 'grpc' &&
      c.serviceName
    ) {
      params.set(
        'serviceName',
        c.serviceName
      );
    }

    if (
      c.network === 'tcp' &&
      c.headerType
    ) {
      params.set(
        'headerType',
        c.headerType
      );
    }

    const query = params.toString();

    return (
      `trojan://${encodeURIComponent(
        c.user
      )}@${c.server}:${c.port}` +
      (query ? `?${query}` : '') +
      (tag ? `#${encodeURIComponent(String(tag))}` : '')
    );
  }

  static buildSS(c, tag = 'Arista_Chain') {
    if (
      !c.server ||
      !c.port ||
      !c.method ||
      !c.password
    ) {
      return null;
    }

    const credentials =
      this.base64Encode(
        `${c.method}:${c.password}`
      )
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/g, '');

    const params =
      new URLSearchParams();

    if (c.plugin) {
      params.set(
        'plugin',
        c.plugin +
        (
          c.pluginOpts
            ? `;${c.pluginOpts}`
            : ''
        )
      );
    }

    const query = params.toString();

    return (
      `ss://${credentials}@${c.server}:${c.port}` +
      (query ? `?${query}` : '') +
      (tag ? `#${encodeURIComponent(String(tag))}` : '')
    );
  }

  static buildHysteria2(c, tag = 'Arista_Chain') {
    if (
      !c.server ||
      !c.port ||
      !c.user
    ) {
      return null;
    }

    const params =
      new URLSearchParams();

    if (c.sni) {
      params.set(
        'sni',
        c.sni
      );
    }

    if (c.obfs) {
      params.set(
        'obfs',
        c.obfs
      );
    }

    if (c.obfsPassword) {
      params.set(
        'obfs-password',
        c.obfsPassword
      );
    }

    if (c.pinSHA256) {
      params.set(
        'pinSHA256',
        c.pinSHA256
      );
    }

    const user =
      encodeURIComponent(
        c.user
      );

    const query = params.toString();

    return (
      `hysteria2://${user}@${c.server}:${c.port}` +
      (query ? `?${query}` : '') +
      (tag ? `#${encodeURIComponent(String(tag))}` : '')
    );
  }

  static normalizeTLS(value) {
    if (!value) {
      return '';
    }

    const v =
      String(value)
        .toLowerCase()
        .trim();

    if (v === 'reality') {
      return 'reality';
    }

    if (
      v === 'tls' ||
      v === 'https' ||
      v === 'tls13'
    ) {
      return 'tls';
    }

    if (
      v === 'none' ||
      v === 'false' ||
      v === 'off' ||
      v === 'disabled'
    ) {
      return '';
    }

    return '';
  }

  static normalizePath(value) {
    if (
      !value ||
      typeof value !== 'string'
    ) {
      return '/';
    }

    let path =
      value.trim();

    path =
      path
        .replace(
          /^https?:\/\//i,
          ''
        )
        .replace(
          /^wss?:\/\//i,
          ''
        );

    if (path.includes('/')) {
      const slash =
        path.indexOf('/');

      path =
        path.slice(slash);
    } else {
      path =
        `/${path}`;
    }

    path =
      path
        .split('#')[0]
        .split('?')[0];

    if (!path) {
      return '/';
    }

    return path;
  }

  static isValidPath(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    const path =
      value.trim();

    if (
      !path ||
      path.length > 4096 ||
      !path.startsWith('/')
    ) {
      return false;
    }

    if (
      /[\u0000-\u001F\u007F]/.test(
        path
      )
    ) {
      return false;
    }

    return true;
  }

  static isValidUUID(value) {
    return isValidUUID(value);
  }

  static isValidRealityPublicKey(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    const key =
      value.trim();

    if (
      !/^[A-Za-z0-9_-]+$/.test(key)
    ) {
      return false;
    }

    if (
      key.length !== 43
    ) {
      return false;
    }

    try {
      let base64 =
        key
          .replace(/-/g, '+')
          .replace(/_/g, '/');

      while (
        base64.length % 4 !== 0
      ) {
        base64 += '=';
      }

      const decoded =
        atob(base64);

      return decoded.length === 32;
    } catch {
      return false;
    }
  }

  static isValidRealityShortId(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    const shortId =
      value.trim();

    if (!shortId) {
      return true;
    }

    return (
      /^[0-9a-fA-F]+$/.test(shortId) &&
      shortId.length <= 16 &&
      shortId.length % 2 === 0
    );
  }

  static isValidFingerprint(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    return this.VALID_FINGERPRINTS.has(
      value.trim().toLowerCase()
    );
  }

  static isValidPort(value) {
    const port =
      Number.parseInt(
        value,
        10
      );

    return (
      Number.isInteger(port) &&
      port >= 1 &&
      port <= 65535 &&
      String(port) ===
        String(value).trim()
    );
  }

  static isValidServer(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    const server =
      value.trim();

    if (
      !server ||
      server.length > 253
    ) {
      return false;
    }

    if (isIP(server)) {
      return true;
    }

    return this.isValidHostname(server);
  }

  static isValidHostname(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    let host =
      value.trim();

    if (
      host.startsWith('[') &&
      host.endsWith(']')
    ) {
      host =
        host.slice(1, -1);
    }

    if (isIP(host)) {
      return true;
    }

    if (
      !host ||
      host.length > 253 ||
      host.endsWith('.')
    ) {
      return false;
    }

    const labels =
      host.split('.');

    if (
      labels.length < 2
    ) {
      return false;
    }

    return labels.every(
      label => {
        if (
          !label ||
          label.length > 63 ||
          label.startsWith('-') ||
          label.endsWith('-')
        ) {
          return false;
        }

        return /^[A-Za-z0-9-]+$/.test(label);
      }
    );
  }

  static isValidSNI(value) {
    if (
      typeof value !== 'string'
    ) {
      return false;
    }

    const sni =
      value.trim();

    if (
      !sni ||
      isIP(sni)
    ) {
      return false;
    }

    return this.isValidHostname(sni);
  }

  static isValidNetwork(value) {
    return this.VALID_NETWORKS.has(
      String(value)
        .trim()
        .toLowerCase()
    );
  }

  static detectOutputProtocol(config) {
    if (
      typeof config !== 'string'
    ) {
      return null;
    }

    const match =
      config.match(
        /^([a-z0-9+.-]+):\/\//i
      );

    if (!match) {
      return null;
    }

    let protocol =
      match[1].toLowerCase();

    if (
      protocol === 'shadowsocks'
    ) {
      protocol = 'ss';
    }

    if (
      protocol === 'hy2'
    ) {
      protocol = 'hysteria2';
    }

    return this.PROFILES[protocol]
      ? protocol
      : null;
  }

  static deduplicate(configs) {
    const seen =
      new Set();

    const result = [];

    for (const config of configs) {
      if (
        typeof config !== 'string'
      ) {
        continue;
      }

      const key =
        config
          .trim()
          .toLowerCase();

      if (
        !key ||
        seen.has(key)
      ) {
        continue;
      }

      seen.add(key);
      result.push(config);
    }

    return result;
  }

  static weightedShuffle(
    array,
    weightKey = 'score'
  ) {
    const result =
      [...array];

    const weights =
      result.map(item => {
        let weight = 1;

        if (
          item &&
          typeof item === 'object'
        ) {
          if (
            Number.isFinite(
              Number(item[weightKey])
            )
          ) {
            weight =
              Math.max(
                1,
                Number(item[weightKey])
              );
          } else {
            if (
              item.tls === 'reality'
            ) {
              weight += 3;
            } else if (
              item.tls === 'tls'
            ) {
              weight += 1;
            }

            if (
              item.sni &&
              !isIP(item.sni)
            ) {
              weight += 2;
            }

            if (
              item.fingerprint &&
              this.isValidFingerprint(
                item.fingerprint
              )
            ) {
              weight += 1;
            }

            if (
              item.network &&
              item.network !== 'tcp'
            ) {
              weight += 1;
            }

            if (
              item.protocol === 'vless' &&
              item.tls === 'reality' &&
              this.isValidRealityPublicKey(
                item.publicKey
              )
            ) {
              weight += 2;
            }

            const popularity =
              this.getPopularityValue(item);

            if (
              popularity > 1
            ) {
              weight += Math.min(
                5,
                Math.log2(
                  popularity + 1
                )
              );
            }
          }
        }

        return weight;
      });

    let totalWeight =
      weights.reduce((a, b) => a + b, 0);

    for (
      let i = result.length - 1;
      i > 0;
      i--
    ) {
      let random =
        Math.random() *
        totalWeight;

      let j = 0;

      for (
        let k = 0;
        k <= i;
        k++
      ) {
        random -= weights[k];

        if (
          random <= 0
        ) {
          j = k;
          break;
        }
      }

      [
        result[i],
        result[j]
      ] = [
        result[j],
        result[i]
      ];

      totalWeight -= weights[i] - weights[j];

      [
        weights[i],
        weights[j]
      ] = [
        weights[j],
        weights[i]
      ];
    }

    return result;
  }

  static shuffle(array) {
    const result =
      [...array];

    for (
      let i = result.length - 1;
      i > 0;
      i--
    ) {
      const j =
        Math.floor(
          Math.random() *
          (i + 1)
        );

      [
        result[i],
        result[j]
      ] = [
        result[j],
        result[i]
      ];
    }

    return result;
  }

  static base64Encode(value) {
    if (
      typeof Buffer !== 'undefined'
    ) {
      return Buffer
        .from(
          value,
          'utf8'
        )
        .toString('base64');
    }

    if (
      typeof TextEncoder !== 'undefined' &&
      typeof btoa === 'function'
    ) {
      const bytes = new TextEncoder().encode(value);
      let binary = "";
      for (const byte of bytes) {
        binary += String.fromCharCode(byte);
      }
      return btoa(binary);
    }

    throw new Error(
      'Base64 encoder unavailable'
    );
  }
}

function getValue(object, ...keys) {
  if (
    !object ||
    typeof object !== 'object'
  ) {
    return '';
  }

  for (const key of keys) {
    if (
      object[key] !== undefined &&
      object[key] !== null &&
      String(object[key]).trim() !== ''
    ) {
      return String(object[key]).trim();
    }
  }

  return '';
}

async function fetchConfigsFromDirectUrls(sourceFilter = "telegram") {
  try {
    const sources = [];

    if (sourceFilter === "both") {
      sources.push("telegram");
      sources.push("github");
    } else if (sourceFilter === "telegram" || sourceFilter === "github") {
      sources.push(sourceFilter);
    }

    if (sources.length === 0) {
      return { vless: [], ss: [], hysteria2: [], vmess: [], trojan: [] };
    }

    const fetchPromises = [];

    for (const source of sources) {
      const urls = CONFIG_URLS[source];
      if (urls) {
        for (const [protocol, url] of Object.entries(urls)) {
          fetchPromises.push(
            fetchConfigsFromUrl(url, protocol).then(result => {
              return { protocol, configs: result, source };
            })
          );
        }
      }
    }

    const settled = await Promise.allSettled(fetchPromises);

    const results = settled
      .filter(item => item.status === "fulfilled")
      .map(item => item.value);

    const sourceConfigs = {
      telegram: {
        vless: [],
        ss: [],
        hysteria2: [],
        vmess: [],
        trojan: []
      },
      github: {
        vless: [],
        ss: [],
        hysteria2: [],
        vmess: [],
        trojan: []
      }
    };

    for (const result of results) {
      if (!result || !sourceConfigs[result.source]) {
        continue;
      }

      if (sourceConfigs[result.source][result.protocol]) {
        sourceConfigs[result.source][result.protocol].push(...result.configs);
      }
    }

    const allVlessConfigs = [];
    const allSSConfigs = [];
    const allHysteria2Configs = [];
    const allVmessConfigs = [];
    const allTrojanConfigs = [];

    ALL_CONFIGS_BY_SOURCE = {
      telegram: {
        vless: [],
        ss: [],
        hysteria2: [],
        vmess: [],
        trojan: []
      },
      github: {
        vless: [],
        ss: [],
        hysteria2: [],
        vmess: [],
        trojan: []
      }
    };

    const sourcesList = sourceFilter === "both"
      ? ["telegram", "github"]
      : sources;

    for (const source of sourcesList) {
      ALL_CONFIGS_BY_SOURCE[source].vless = sourceConfigs[source].vless;
      ALL_CONFIGS_BY_SOURCE[source].ss = sourceConfigs[source].ss;
      ALL_CONFIGS_BY_SOURCE[source].hysteria2 = sourceConfigs[source].hysteria2;
      ALL_CONFIGS_BY_SOURCE[source].vmess = sourceConfigs[source].vmess;
      ALL_CONFIGS_BY_SOURCE[source].trojan = sourceConfigs[source].trojan;

      allVlessConfigs.push(...sourceConfigs[source].vless);
      allSSConfigs.push(...sourceConfigs[source].ss);
      allHysteria2Configs.push(...sourceConfigs[source].hysteria2);
      allVmessConfigs.push(...sourceConfigs[source].vmess);
      allTrojanConfigs.push(...sourceConfigs[source].trojan);
    }

    return {
      vless: [...new Set(allVlessConfigs)],
      ss: [...new Set(allSSConfigs)],
      hysteria2: [...new Set(allHysteria2Configs)],
      vmess: [...new Set(allVmessConfigs)],
      trojan: [...new Set(allTrojanConfigs)]
    };

  } catch (error) {
    console.error("Error fetching configs from direct URLs:", error);
    return { vless: [], ss: [], hysteria2: [], vmess: [], trojan: [] };
  }
}

async function getConfigsWithCache(env, sourceFilter) {
  const CACHE_KEY = `cached_configs_${sourceFilter || "telegram"}`;
  const MAX_AGE = 3 * 60 * 60 * 1000;

  let cached = null;

  try {
    cached = await env.KV.get(CACHE_KEY, { type: "json" });
  } catch (e) {
    console.error("KV read failed:", e);
  }

  if (
    cached &&
    cached.timestamp &&
    (Date.now() - cached.timestamp) < MAX_AGE &&
    cached.bySource
  ) {
    restoreFromCache(cached, sourceFilter);
    return cached.merged;
  }

  const merged = await fetchConfigsFromDirectUrls(sourceFilter);

  const payload = {
    timestamp: Date.now(),
    bySource: ALL_CONFIGS_BY_SOURCE,
    merged
  };

  try {
    await env.KV.put(CACHE_KEY, JSON.stringify(payload), {
      expirationTtl: 10800
    });
  } catch (e) {
    console.error("KV write failed:", e);
  }

  return merged;
}

function restoreFromCache(cached, sourceFilter) {
  if (!cached || !cached.bySource) {
    return;
  }

  if (sourceFilter === "both") {
    ALL_CONFIGS_BY_SOURCE = cached.bySource;
    return;
  }

  ALL_CONFIGS_BY_SOURCE = {
    telegram: { vless: [], ss: [], hysteria2: [], vmess: [], trojan: [] },
    github: { vless: [], ss: [], hysteria2: [], vmess: [], trojan: [] }
  };

  const sourceData = cached.bySource[sourceFilter];

  if (sourceData) {
    for (const protocol of ['vless', 'ss', 'hysteria2', 'vmess', 'trojan']) {
      ALL_CONFIGS_BY_SOURCE[sourceFilter][protocol] = sourceData[protocol] || [];
    }
  }
}

async function fetchConfigsFromUrl(url, protocol) {
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 15000);

    let response;
    try {
      response = await fetch(url, {
        signal: controller.signal,
        headers: {
          "user-agent": "AristaPanel/2.5.7"
        }
      });
    } finally {
      clearTimeout(timeoutId);
    }

    if (!response.ok) {
      throw new Error(`Failed to fetch ${url}: ${response.status}`);
    }

    const text = await response.text();
    const validConfigs = ConfigProcessor.extractValidConfigs(text, protocol);
    return validConfigs;
  } catch (error) {
    console.error(`Error fetching ${url}:`, error);
    return [];
  }
}

function shuffleArray(array) {
  const shuffled = [...array];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }
  return shuffled;
}

function getConfigNetworkType(config) {
  try {
    const parsed = parseConfig(config);
    if (!parsed || !parsed.valid) return 'tcp';
    return parsed.transport.type || 'tcp';
  } catch {
    return 'tcp';
  }
}

function getConfigSecurityType(config) {
  try {
    const parsed = parseConfig(config);
    if (!parsed || !parsed.valid) return "none";
    if (parsed.security.reality) return "reality";
    if (parsed.security.tls) return "tls";
    return "none";
  } catch {
    return "none";
  }
}

function filterConfigs(configs, networkFilter, securityFilter) {
  return configs.filter(config => {
    const networkType = getConfigNetworkType(config);
    const securityType = getConfigSecurityType(config);

    const networkMatch = networkFilter === "all" || networkType === networkFilter;
    const securityMatch = securityFilter === "all" || securityType === securityFilter;

    return networkMatch && securityMatch;
  });
}

function getSelectedProtocols(protocolSettings) {
  if (!protocolSettings || typeof protocolSettings !== 'object') {
    return ['vless', 'ss', 'hysteria2', 'vmess', 'trojan'];
  }

  const selected = [];
  if (protocolSettings.vless === true || protocolSettings.vless === 'true') selected.push('vless');
  if (protocolSettings.ss === true || protocolSettings.ss === 'true') selected.push('ss');
  if (protocolSettings.hysteria2 === true || protocolSettings.hysteria2 === 'true') selected.push('hysteria2');
  if (protocolSettings.vmess === true || protocolSettings.vmess === 'true') selected.push('vmess');
  if (protocolSettings.trojan === true || protocolSettings.trojan === 'true') selected.push('trojan');

  return selected.length > 0 ? selected : ['vless', 'ss', 'hysteria2', 'vmess', 'trojan'];
}

function getAllConfigsByProtocols(protocolSettings, sourceFilter = 'both') {
  const selectedProtocols = getSelectedProtocols(protocolSettings);
  const allConfigs = [];

  let sources = [];
  if (sourceFilter === 'both') {
    sources = ['telegram', 'github'];
  } else if (sourceFilter === 'telegram' || sourceFilter === 'github') {
    sources = [sourceFilter];
  } else {
    sources = ['telegram', 'github'];
  }

  for (const source of sources) {
    if (selectedProtocols.includes('vless')) {
      allConfigs.push(...(ALL_CONFIGS_BY_SOURCE[source]?.vless || []));
    }
    if (selectedProtocols.includes('ss')) {
      allConfigs.push(...(ALL_CONFIGS_BY_SOURCE[source]?.ss || []));
    }
    if (selectedProtocols.includes('hysteria2')) {
      allConfigs.push(...(ALL_CONFIGS_BY_SOURCE[source]?.hysteria2 || []));
    }
    if (selectedProtocols.includes('vmess')) {
      allConfigs.push(...(ALL_CONFIGS_BY_SOURCE[source]?.vmess || []));
    }
    if (selectedProtocols.includes('trojan')) {
      allConfigs.push(...(ALL_CONFIGS_BY_SOURCE[source]?.trojan || []));
    }
  }

  return allConfigs;
}

function getRandomConfigsFromEachSource(limit, protocolSettings, sourceFilter = 'both') {
  if (limit === "all") {
    return getAllConfigsByProtocols(protocolSettings, sourceFilter);
  }

  const limitNum = parseInt(limit, 10);
  if (isNaN(limitNum) || limitNum <= 0) {
    return getAllConfigsByProtocols(protocolSettings, sourceFilter);
  }

  const selectedProtocols = getSelectedProtocols(protocolSettings);
  if (!selectedProtocols.length) {
    return [];
  }

  const sources = sourceFilter === 'telegram' || sourceFilter === 'github'
    ? [sourceFilter]
    : ['telegram', 'github'];

  const sourcePools = sources.map(source => {
    const protocols = {};

    for (const protocol of selectedProtocols) {
      protocols[protocol] = shuffleArray([
        ...new Set(ALL_CONFIGS_BY_SOURCE[source]?.[protocol] || [])
      ]);
    }

    return {
      source,
      protocols,
      totalConfigs: selectedProtocols.reduce(
        (total, protocol) => total + protocols[protocol].length,
        0
      ),
      target: 0,
      count: 0
    };
  }).filter(pool => pool.totalConfigs > 0);

  if (!sourcePools.length) {
    return [];
  }

  const totalAvailable = sourcePools.reduce(
    (total, pool) => total + pool.totalConfigs,
    0
  );

  const targetLimit = Math.min(limitNum, totalAvailable);

  const baseSourceTarget = Math.floor(
    targetLimit / sourcePools.length
  );

  let sourceRemainder = targetLimit % sourcePools.length;

  for (const pool of shuffleArray(sourcePools)) {
    pool.target = baseSourceTarget + (sourceRemainder > 0 ? 1 : 0);
    sourceRemainder--;
    pool.count = Math.min(pool.target, pool.totalConfigs);
  }

  let remaining = targetLimit - sourcePools.reduce(
    (total, pool) => total + pool.count,
    0
  );

  while (remaining > 0) {
    const candidates = shuffleArray(
      sourcePools.filter(pool => pool.count < pool.totalConfigs)
    );

    if (!candidates.length) {
      break;
    }

    const minCount = Math.min(
      ...candidates.map(pool => pool.count)
    );

    const balancedCandidates = candidates.filter(
      pool => pool.count === minCount
    );

    const selectedPool =
      balancedCandidates[
        Math.floor(Math.random() * balancedCandidates.length)
      ];

    selectedPool.count++;
    remaining--;
  }

  const result = [];

  for (const sourcePool of sourcePools) {
    if (sourcePool.count <= 0) {
      continue;
    }

    const protocolBuckets = selectedProtocols
      .filter(protocol => sourcePool.protocols[protocol]?.length)
      .map(protocol => ({
        protocol,
        configs: sourcePool.protocols[protocol],
        target: 0,
        count: 0
      }));

    if (!protocolBuckets.length) {
      continue;
    }

    const baseProtocolTarget = Math.floor(
      sourcePool.count / protocolBuckets.length
    );

    let protocolRemainder =
      sourcePool.count % protocolBuckets.length;

    for (const bucket of shuffleArray(protocolBuckets)) {
      bucket.target =
        baseProtocolTarget + (protocolRemainder > 0 ? 1 : 0);

      protocolRemainder--;

      bucket.count = Math.min(
        bucket.target,
        bucket.configs.length
      );
    }

    let protocolRemaining = sourcePool.count - protocolBuckets.reduce(
      (total, bucket) => total + bucket.count,
      0
    );

    while (protocolRemaining > 0) {
      const candidates = shuffleArray(
        protocolBuckets.filter(
          bucket => bucket.count < bucket.configs.length
        )
      );

      if (!candidates.length) {
        break;
      }

      const minCount = Math.min(
        ...candidates.map(bucket => bucket.count)
      );

      const balancedCandidates = candidates.filter(
        bucket => bucket.count === minCount
      );

      const selectedBucket =
        balancedCandidates[
          Math.floor(Math.random() * balancedCandidates.length)
        ];

      selectedBucket.count++;
      protocolRemaining--;
    }

    for (const bucket of protocolBuckets) {
      if (bucket.count > 0) {
        result.push(
          ...shuffleArray(bucket.configs).slice(0, bucket.count)
        );
      }
    }
  }

  return shuffleArray(result).slice(0, targetLimit);
}

function applyFragmentSettings(configUrl, fragmentSettings) {
  if (!fragmentSettings || Object.keys(fragmentSettings).length === 0 || !fragmentSettings.enabled) {
    return configUrl;
  }

  const parsed = parseConfig(configUrl);
  if (!parsed || !parsed.valid) return configUrl;

  const supportedProtocols = ["vless", "vmess", "trojan", "ss"];
  if (!supportedProtocols.includes(parsed.protocol)) return configUrl;

  const transportType = String(parsed.transport?.type || "tcp").toLowerCase();
  const supportedTransports = ["tcp"];

  if (!supportedTransports.includes(transportType)) {
    return configUrl;
  }

  try {
    if (parsed.protocol === "vmess") {
      const vmessData = decodeVmessBase64(configUrl);
      if (!vmessData || typeof vmessData !== "object") {
        return configUrl;
      }

      vmessData.fragment = true;

      if (fragmentSettings.packets) {
        vmessData.fragmentPackets = String(fragmentSettings.packets);
      }

      if (fragmentSettings.length) {
        vmessData.fragmentLength = String(fragmentSettings.length);
      }

      if (fragmentSettings.interval) {
        vmessData.fragmentInterval = String(fragmentSettings.interval);
      }

      if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
        vmessData.fragmentSleep = String(fragmentSettings.sleep);
      }

      const encoded = encodeVmessConfig(vmessData);
      if (!encoded) return configUrl;

      const validation = parseConfig(encoded);
      if (!validation || !validation.valid || validation.protocol !== "vmess") {
        return configUrl;
      }

      return encoded;
    }

    const url = new URL(configUrl);

    url.searchParams.set("fragment", "true");

    if (fragmentSettings.packets) {
      url.searchParams.set("fragmentPackets", String(fragmentSettings.packets));
    }

    if (fragmentSettings.length) {
      url.searchParams.set("fragmentLength", String(fragmentSettings.length));
    }

    if (fragmentSettings.interval) {
      url.searchParams.set("fragmentInterval", String(fragmentSettings.interval));
    }

    if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
      url.searchParams.set("fragmentSleep", String(fragmentSettings.sleep));
    }

    return url.toString();
  } catch (e) {
    return configUrl;
  }
}

function applyCustomSettings(configUrl, settings) {
  try {
    const parsed = parseConfig(configUrl);
    if (!parsed || !parsed.valid) return configUrl;

    const protocol = parsed.protocol;

    if (protocol === "ss") {
      const cleanipList = getCleanIPList(settings);

      if (cleanipList.length > 0) {
        const url = new URL(configUrl);

        let method = parsed.authentication?.method || "";
        let password = parsed.authentication?.password || "";

        if (!method || !password) {
          try {
            const userInfo = decodeURIComponent(url.username || "");
            if (userInfo) {
              const decoded = atob(
                userInfo
                  .replace(/-/g, "+")
                  .replace(/_/g, "/")
              );

              const separator = decoded.indexOf(":");

              if (separator !== -1) {
                method = decoded.substring(0, separator);
                password = decoded.substring(separator + 1);
              }
            }
          } catch {}
        }

        if (method && password) {
          const methodPassword = btoa(`${method}:${password}`)
            .replace(/=/g, '')
            .replace(/\+/g, '-')
            .replace(/\//g, '_');

          url.username = methodPassword;
          url.password = "";
          url.hostname = cleanipList[0];

          return url.toString();
        }
      }

      return configUrl;
    }

    if (protocol === "hysteria2") {
      const url = new URL(configUrl);
      const params = Object.fromEntries(url.searchParams.entries());

      const getPriorityValue = (settingKey, paramKey) => {
        return ConfigProcessor.getPriorityValue(settings, params, settingKey, paramKey);
      };

      const cleanipList = getCleanIPList(settings, params);
      if (cleanipList.length > 0) {
        url.hostname = cleanipList[0];
      }

      const domainValue = getPriorityValue('domain', 'domain');
      const hostValue = getPriorityValue('domain', 'host') || domainValue;

      if (hostValue && hostValue !== 'none') {
        url.searchParams.set('host', hostValue);
      }

      const sniValue = getPriorityValue('sni', 'sni') || hostValue || domainValue;
      if (sniValue && sniValue !== 'none') {
        url.searchParams.set('sni', sniValue);
      }

      if (settings.fingerprint && settings.fingerprint !== 'none') {
        url.searchParams.set('fingerprint', settings.fingerprint);
      }

      if (settings.alpn && settings.alpn !== 'none') {
        url.searchParams.set('alpn', settings.alpn);
      }

      return url.toString();
    }

    if (protocol === "vmess") {
      const data = decodeVmessBase64(configUrl);
      if (!data) return configUrl;

      const params = data;

      const getPriorityValue = (settingKey, paramKey) => {
        return ConfigProcessor.getPriorityValue(settings, params, settingKey, paramKey);
      };

      const cleanipList = getCleanIPList(settings, params);
      if (cleanipList.length > 0) {
        data.add = cleanipList[0];
      }

      const domainValue = getPriorityValue('domain', 'domain');
      const hostValue = getPriorityValue('domain', 'host') || domainValue;
      const sniValue = getPriorityValue('sni', 'sni') || hostValue || domainValue;

      if (hostValue && hostValue !== 'none') {
        data.host = hostValue;
      }

      if (sniValue && sniValue !== 'none') {
        data.sni = sniValue;
      }

      if (settings.fingerprint && settings.fingerprint !== 'none') {
        data.fp = settings.fingerprint;
      }

      if (settings.alpn && settings.alpn !== 'none') {
        data.alpn = settings.alpn;
      }

      if (settings.network && settings.network !== 'none') {
        data.net = settings.network;
      }

      if (settings.tls && settings.tls !== 'none') {
        data.tls = settings.tls === 'enabled' ? 'tls' : '';
      }

      const fragmentSettings = settings.fragment;
      if (fragmentSettings && fragmentSettings.enabled) {
        data.fragment = true;
        if (fragmentSettings.packets) {
          data.fragmentPackets = String(fragmentSettings.packets);
        }
        if (fragmentSettings.length) {
          data.fragmentLength = String(fragmentSettings.length);
        }
        if (fragmentSettings.interval) {
          data.fragmentInterval = String(fragmentSettings.interval);
        }
        if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
          data.fragmentSleep = String(fragmentSettings.sleep);
        }
      }

      return encodeVmessConfig(data);
    }

    if (protocol === "trojan") {
      const url = new URL(configUrl);
      const params = Object.fromEntries(url.searchParams.entries());

      const getPriorityValue = (settingKey, paramKey) => {
        return ConfigProcessor.getPriorityValue(settings, params, settingKey, paramKey);
      };

      const cleanipList = getCleanIPList(settings, params);
      if (cleanipList.length > 0) {
        url.hostname = cleanipList[0];
      }

      const domainValue = getPriorityValue('domain', 'domain');
      const hostValue = getPriorityValue('domain', 'host') || domainValue;

      if (hostValue && hostValue !== 'none') {
        url.searchParams.set('host', hostValue);
      }

      const sniValue = getPriorityValue('sni', 'sni') || hostValue || domainValue;
      if (sniValue && sniValue !== 'none') {
        url.searchParams.set('sni', sniValue);
      }

      if (settings.fingerprint && settings.fingerprint !== 'none') {
        url.searchParams.set('fp', settings.fingerprint);
      }

      if (settings.alpn && settings.alpn !== 'none') {
        url.searchParams.set('alpn', settings.alpn);
      }

      const fragmentSettings = settings.fragment;
      if (fragmentSettings && fragmentSettings.enabled) {
        url.searchParams.set("fragment", "true");
        if (fragmentSettings.packets) {
          url.searchParams.set("fragmentPackets", String(fragmentSettings.packets));
        }
        if (fragmentSettings.length) {
          url.searchParams.set("fragmentLength", String(fragmentSettings.length));
        }
        if (fragmentSettings.interval) {
          url.searchParams.set("fragmentInterval", String(fragmentSettings.interval));
        }
        if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
          url.searchParams.set("fragmentSleep", String(fragmentSettings.sleep));
        }
      }

      return url.toString();
    }

    const url = new URL(configUrl);
    const params = Object.fromEntries(url.searchParams.entries());

    const getPriorityValue = (settingKey, paramKey) => {
      return ConfigProcessor.getPriorityValue(settings, params, settingKey, paramKey);
    };

    if (settings.dns && settings.dns !== 'none') {
      url.searchParams.set('dns', settings.dns);
    }

    if (settings.direct && settings.direct !== 'none') {
      url.searchParams.set('direct', settings.direct);
    }

    const cleanipList = getCleanIPList(settings, params);
    if (cleanipList.length > 0) {
      url.hostname = cleanipList[0];
    }

    const domainValue = getPriorityValue('domain', 'domain');
    const hostValue = getPriorityValue('domain', 'host') || domainValue;

    if (hostValue && hostValue !== 'none') {
      url.searchParams.set('host', hostValue);
      url.searchParams.set('domain', hostValue);
    }

    const result = ConfigProcessor.getFinalServerAndSNI(settings, params, url);

    if (cleanipList.length > 0) {
      url.hostname = cleanipList[0];
    }

    if (settings.sni && settings.sni !== 'none') {
      url.searchParams.set('sni', settings.sni);
    } else if (params.sni && params.sni !== 'none') {
      url.searchParams.set('sni', params.sni);
    } else if (result.finalSni && result.finalSni !== 'none') {
      url.searchParams.set('sni', result.finalSni);
    } else if (hostValue && hostValue !== 'none') {
      url.searchParams.set('sni', hostValue);
    }

    if (settings.alpn && settings.alpn !== 'none') {
      url.searchParams.set('alpn', settings.alpn);
    }

    if (settings.ipver && settings.ipver !== 'none') {
      url.searchParams.set('ipver', settings.ipver);
    }

    if (settings.network && settings.network !== 'none') {
      url.searchParams.set('type', settings.network);
    }

    if (settings.tls && settings.tls !== 'none') {
      url.searchParams.set('security', settings.tls === 'enabled' ? 'tls' : 'none');
    }

    if (settings.udp && settings.udp !== 'none') {
      url.searchParams.set('udp', settings.udp === 'enabled' ? 'true' : 'false');
    }

    if (settings.fingerprint && settings.fingerprint !== 'none') {
      url.searchParams.set('fp', settings.fingerprint);
    }

    const fragmentSettings = settings.fragment;
    if (fragmentSettings && fragmentSettings.enabled) {
      url.searchParams.set("fragment", "true");
      if (fragmentSettings.packets) {
        url.searchParams.set("fragmentPackets", String(fragmentSettings.packets));
      }
      if (fragmentSettings.length) {
        url.searchParams.set("fragmentLength", String(fragmentSettings.length));
      }
      if (fragmentSettings.interval) {
        url.searchParams.set("fragmentInterval", String(fragmentSettings.interval));
      }
      if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
        url.searchParams.set("fragmentSleep", String(fragmentSettings.sleep));
      }
    }

    return url.toString();

  } catch (e) {
    return configUrl;
  }
}

function vlessToV2RayCustom(urlStr, index, settings) {
  try {
    settings = settings || {};

    const parsed = parseConfig(urlStr);
    if (!parsed || !parsed.valid || parsed.protocol !== "vless") {
      return null;
    }

    const originalName = parsed.fragment || "VLESS";
    const configName = `${originalName} #${index + 1}`;

    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return null;
    }

    const params = url.searchParams;

    const getParam = (...keys) => {
      for (const key of keys) {
        const value = params.get(key);
        if (value !== null && value !== "") {
          return value.trim();
        }
      }
      return undefined;
    };

    const getPriorityValue = (settingKey, ...paramKeys) => {
      if (
        settings &&
        settings[settingKey] !== undefined &&
        settings[settingKey] !== null &&
        String(settings[settingKey]).trim() !== "" &&
        String(settings[settingKey]).trim().toLowerCase() !== "none"
      ) {
        return String(settings[settingKey]).trim();
      }

      return getParam(...paramKeys);
    };

    const normalizeHostname = value => {
      if (!value || typeof value !== "string") {
        return "";
      }

      let host = value.trim();

      host = host
        .replace(/^https?:\/\//i, "")
        .split("/")[0]
        .split("?")[0]
        .split("#")[0]
        .trim();

      if (host.startsWith("[") && host.endsWith("]")) {
        host = host.slice(1, -1);
      }

      return host;
    };

    const isValidHostname = value => {
      const host = normalizeHostname(value);

      if (!host || host.length > 253) {
        return false;
      }

      if (isIP(host)) {
        return true;
      }

      if (
        host === "localhost" ||
        host === "localhost.localdomain"
      ) {
        return true;
      }

      if (host.endsWith(".")) {
        return false;
      }

      const labels = host.split(".");

      if (labels.length < 2) {
        return false;
      }

      return labels.every(label => {
        if (!label || label.length > 63) {
          return false;
        }

        if (
          label.startsWith("-") ||
          label.endsWith("-")
        ) {
          return false;
        }

        return /^[A-Za-z0-9-]+$/.test(label);
      });
    };

    const isValidSNI = value => {
      const sni = normalizeHostname(value);

      if (!sni) {
        return false;
      }

      if (isIP(sni)) {
        return false;
      }

      return isValidHostname(sni);
    };

    const isValidRealityPublicKey = value => {
      if (!value || typeof value !== "string") {
        return false;
      }

      const key = value.trim();

      if (!/^[A-Za-z0-9_-]+$/.test(key)) {
        return false;
      }

      if (key.length !== 43) {
        return false;
      }

      try {
        let base64 = key
          .replace(/-/g, "+")
          .replace(/_/g, "/");

        while (base64.length % 4 !== 0) {
          base64 += "=";
        }

        const decoded = atob(base64);

        return decoded.length === 32;
      } catch {
        return false;
      }
    };

    const isValidRealityShortId = value => {
      if (!value || typeof value !== "string") {
        return true;
      }

      const shortId = value.trim();

      if (!shortId) {
        return true;
      }

      if (!/^[0-9a-fA-F]+$/.test(shortId)) {
        return false;
      }

      if (shortId.length > 16) {
        return false;
      }

      return shortId.length % 2 === 0;
    };

    const normalizeWsPath = value => {
      if (!value || typeof value !== "string") {
        return "/";
      }

      let path = value.trim();

      path = path
        .replace(/^wss?:\/\//i, "")
        .replace(/^https?:\/\//i, "");

      if (!path.startsWith("/")) {
        path = `/${path}`;
      }

      path = path
        .split("#")[0]
        .split("?")[0];

      if (!path || path === "/") {
        return "/";
      }

      if (path.length > 4096) {
        return null;
      }

      if (/[\u0000-\u001F\u007F]/.test(path)) {
        return null;
      }

      return path;
    };

    const isValidFingerprint = value => {
      if (!value || typeof value !== "string") {
        return false;
      }

      const fingerprint = value.trim().toLowerCase();

      const validFingerprints = new Set([
        "chrome",
        "firefox",
        "edge",
        "safari",
        "360",
        "qq",
        "ios",
        "android"
      ]);

      return validFingerprints.has(fingerprint);
    };

    const cleanipValue =
      getPriorityValue("cleanip", "cleanip");

    const domainValue =
      getPriorityValue("domain", "domain") ||
      getParam("host");

    const hostValue =
      getPriorityValue("domain", "host") ||
      domainValue ||
      parsed.transport?.host ||
      "";

    const normalizedHost = normalizeHostname(hostValue);

    if (normalizedHost && !isValidHostname(normalizedHost)) {
      return null;
    }

    const sniValue =
      getPriorityValue("sni", "sni") ||
      parsed.security?.sni ||
      hostValue ||
      parsed.transport?.host ||
      parsed.server;

    const cleanipList = (cleanipValue || "")
      .split(",")
      .map(i => i.trim())
      .filter(Boolean);

    for (const ip of cleanipList) {
      if (!isIP(ip)) {
        return null;
      }
    }

    const finalServer =
      cleanipList[0] ||
      parsed.server;

    if (!finalServer || typeof finalServer !== "string") {
      return null;
    }

    const normalizedServer = normalizeHostname(finalServer);

    if (!isValidHostname(normalizedServer)) {
      return null;
    }

    let finalSni = normalizeHostname(sniValue);

    if (!finalSni || isIP(finalSni)) {
      finalSni = normalizeHostname(
        domainValue ||
        hostValue ||
        parsed.transport?.host ||
        parsed.server ||
        "cloudflare.com"
      );
    }

    if (!finalSni || !isValidSNI(finalSni)) {
      finalSni = "cloudflare.com";
    }

    const fingerprintRaw =
      getPriorityValue(
        "fingerprint",
        "fp",
        "fingerprint"
      ) ||
      parsed.security?.fingerprint ||
      "chrome";

    const normalizedFingerprint =
      String(fingerprintRaw)
        .trim()
        .toLowerCase();

    const fingerprintValue =
      isValidFingerprint(normalizedFingerprint)
        ? normalizedFingerprint
        : "chrome";

    const alpnValue =
      getPriorityValue("alpn", "alpn") ||
      parsed.security?.alpn;

    const networkType =
      getPriorityValue("network", "type") ||
      parsed.transport?.type ||
      "tcp";

    const normalizedNetworkTypeRaw =
      String(networkType)
        .trim()
        .toLowerCase();

    const validNetworkTypes = new Set([
      "tcp",
      "ws",
      "grpc",
      "http",
      "h2",
      "httpupgrade",
      "splithttp",
      "xhttp"
    ]);

    const normalizedNetworkType =
      validNetworkTypes.has(normalizedNetworkTypeRaw)
        ? normalizedNetworkTypeRaw
        : "tcp";

    const tlsValue =
      getPriorityValue(
        "tls",
        "security",
        "tls"
      );

    const normalizedTlsValue =
      tlsValue
        ? String(tlsValue).trim().toLowerCase()
        : "";

    const ipverValue =
      getPriorityValue("ipver", "ipver");

    const uuidValue =
      parsed.uuid?.value ||
      parsed.user ||
      getParam("uuid") ||
      "";

    if (!isValidUUID(uuidValue)) {
      return null;
    }

    const normalizedUUID =
      uuidValue.trim().toLowerCase();

    const portValue =
      Number.parseInt(parsed.port, 10);

    if (
      !Number.isInteger(portValue) ||
      portValue < 1 ||
      portValue > 65535
    ) {
      return null;
    }

    const outbound = {
      protocol: "vless",
      tag: configName,
      settings: {
        vnext: [
          {
            address: normalizedServer,
            port: portValue,
            users: [
              {
                id: normalizedUUID,
                encryption: "none",
                flow: parsed.security?.flow || "",
                level: 8
              }
            ]
          }
        ]
      }
    };

    const realityEnabled =
      Boolean(parsed.security?.reality) ||
      normalizedTlsValue === "reality" ||
      getParam("security")?.toLowerCase() === "reality";

    const tlsDisabled =
      normalizedTlsValue === "disabled" ||
      normalizedTlsValue === "false" ||
      normalizedTlsValue === "none" ||
      normalizedTlsValue === "off";

    const explicitTls =
      normalizedTlsValue === "tls" ||
      normalizedTlsValue === "true" ||
      normalizedTlsValue === "on";

    const tlsDetected =
      Boolean(parsed.security?.tls);

    const tlsEnabled =
      !realityEnabled &&
      !tlsDisabled &&
      (explicitTls || tlsDetected);

    if (!tlsEnabled && !realityEnabled) {
      return null;
    }

    if (tlsEnabled || realityEnabled) {
      const streamSettings = {
        network: normalizedNetworkType,
        security: realityEnabled ? "reality" : "tls"
      };

      if (realityEnabled) {
        const publicKey =
          parsed.security?.publicKey ||
          getParam(
            "pbk",
            "public-key",
            "publicKey"
          ) ||
          "";

        const shortId =
          parsed.security?.shortId ||
          getParam(
            "sid",
            "short-id",
            "shortId"
          ) ||
          "";

        if (!isValidRealityPublicKey(publicKey)) {
          return null;
        }

        if (
          shortId &&
          !isValidRealityShortId(shortId)
        ) {
          return null;
        }

        streamSettings.realitySettings = {
          show: false,
          publicKey: publicKey.trim(),
          shortId: shortId
            ? shortId.trim().toLowerCase()
            : "",
          spiderX: "/",
          serverName: finalSni,
          fingerprint: fingerprintValue
        };

        if (alpnValue && alpnValue !== "none") {
          const alpnList = String(alpnValue)
            .split(",")
            .map(s => s.trim())
            .filter(Boolean);

          if (alpnList.length > 0) {
            streamSettings.realitySettings.alpn = alpnList;
          }
        }
      } else {
        streamSettings.tlsSettings = {
          allowInsecure: false,
          serverName: finalSni,
          fingerprint: fingerprintValue
        };

        if (alpnValue && alpnValue !== "none") {
          const alpnList = String(alpnValue)
            .split(",")
            .map(s => s.trim())
            .filter(Boolean);

          if (alpnList.length > 0) {
            streamSettings.tlsSettings.alpn = alpnList;
          }
        }
      }

      if (normalizedNetworkType === "ws") {
        const wsPath = normalizeWsPath(
          parsed.transport?.path ||
          getParam("path") ||
          "/"
        );

        if (wsPath === null) {
          return null;
        }

        streamSettings.wsSettings = {
          path: wsPath,
          headers: {
            Host: normalizedHost || finalSni
          }
        };

        const earlyData =
          getParam(
            "ed",
            "max-early-data"
          );

        if (earlyData) {
          const parsedEarlyData =
            Number.parseInt(
              earlyData,
              10
            );

          if (
            !Number.isInteger(parsedEarlyData) ||
            parsedEarlyData < 0 ||
            parsedEarlyData > 65535
          ) {
            return null;
          }

          streamSettings.wsSettings.maxEarlyData =
            parsedEarlyData;

          streamSettings.wsSettings.earlyDataHeaderName =
            getParam(
              "eh",
              "early-data-header-name"
            ) ||
            "Sec-WebSocket-Protocol";
        }
      } else if (
        normalizedNetworkType === "grpc"
      ) {
        const serviceName =
          parsed.transport?.serviceName ||
          getParam(
            "serviceName",
            "service-name"
          ) ||
          "GunService";

        if (
          typeof serviceName !== "string" ||
          !serviceName.trim() ||
          serviceName.length > 256
        ) {
          return null;
        }

        streamSettings.grpcSettings = {
          serviceName: serviceName.trim()
        };
      } else if (
        normalizedNetworkType === "http" ||
        normalizedNetworkType === "h2"
      ) {
        const httpHost =
          normalizeHostname(
            hostValue ||
            finalSni
          );

        if (
          !httpHost ||
          !isValidHostname(httpHost)
        ) {
          return null;
        }

        const httpPath =
          normalizeWsPath(
            parsed.transport?.path ||
            getParam("path") ||
            "/"
          );

        if (httpPath === null) {
          return null;
        }

        streamSettings.httpSettings = {
          host: [httpHost],
          path: httpPath
        };
      }

      const fragmentSettings = settings.fragment;
      if (fragmentSettings && fragmentSettings.enabled) {
        if (!streamSettings.fragment) {
          streamSettings.fragment = {};
        }

        if (fragmentSettings.packets) {
          streamSettings.fragment.packets = String(fragmentSettings.packets);
        }

        if (fragmentSettings.length) {
          streamSettings.fragment.length = String(fragmentSettings.length);
        }

        if (fragmentSettings.interval) {
          streamSettings.fragment.interval = String(fragmentSettings.interval);
        }

        if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
          streamSettings.fragment.sleep = Number(fragmentSettings.sleep);
        }
      }

      outbound.streamSettings = streamSettings;
    }

    if (
      ipverValue &&
      ipverValue !== "none" &&
      ipverValue !== "auto"
    ) {
      outbound.settings.vnext[0].address =
        normalizedServer;
    }

    return outbound;
  } catch (e) {
    return null;
  }
}

function ssToV2RayCustom(ssUrl, index, settings) {
  try {
    settings = settings || {};

    const parsed = parseConfig(ssUrl);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "ss"
    ) {
      return null;
    }

    let url;

    try {
      url = new URL(ssUrl);
    } catch {
      return null;
    }

    let method =
      parsed.authentication?.method || "";

    let password =
      parsed.authentication?.password || "";

    if (!method || !password) {
      try {
        const userInfo =
          decodeURIComponent(
            url.username || ""
          );

        if (userInfo) {
          let decoded = "";

          try {
            decoded = atob(
              userInfo
                .replace(/-/g, "+")
                .replace(/_/g, "/") +
              "=".repeat(
                (4 -
                  (userInfo.length % 4)) %
                  4
              )
            );
          } catch {
            decoded = "";
          }

          const separator =
            decoded.indexOf(":");

          if (separator !== -1) {
            method =
              decoded
                .substring(0, separator)
                .trim();

            password =
              decoded
                .substring(separator + 1);
          }
        }
      } catch {}
    }

    if (!method || !password) {
      return null;
    }

    const normalizedMethod =
      String(method)
        .trim()
        .toLowerCase();

    const allowedMethods = new Set([
      "2022-blake3-aes-128-gcm",
      "2022-blake3-aes-256-gcm",
      "aes-256-gcm",
      "aes-128-gcm",
      "chacha20-poly1305",
      "chacha20-ietf-poly1305",
      "xchacha20-poly1305",
      "xchacha20-ietf-poly1305",
      "aes-128-cfb",
      "aes-256-cfb",
      "chacha20",
      "chacha20-ietf"
    ]);

    if (!allowedMethods.has(normalizedMethod)) {
      return null;
    }

    const originalName =
      parsed.fragment ||
      "Shadowsocks";

    const configName =
      `${originalName} #${index + 1}`;

    const cleanipList =
      typeof getCleanIPList === "function"
        ? getCleanIPList(settings)
        : [];

    const server =
      cleanipList.length > 0
        ? cleanipList[0]
        : parsed.server;

    if (
      !server ||
      typeof server !== "string"
    ) {
      return null;
    }

    const port =
      Number.parseInt(
        parsed.port,
        10
      );

    if (
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return null;
    }

    const outbound = {
      protocol: "shadowsocks",
      tag: configName,
      settings: {
        servers: [
          {
            address: server,
            port: port,
            method: normalizedMethod,
            password: password,
            level: 8
          }
        ]
      }
    };

    const fragmentSettings =
      settings.fragment;

    if (
      fragmentSettings &&
      fragmentSettings.enabled
    ) {
      outbound.streamSettings = {
        network: "tcp",
        sockopt: {
          dialerProxy: "fragment"
        }
      };
    }

    return outbound;

  } catch (e) {
    return null;
  }
}

function hysteria2ToV2RayCustom(urlStr, index, settings) {
  try {
    settings = settings || {};

    const parsed = parseConfig(urlStr);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "hysteria2"
    ) {
      return null;
    }

    const originalName =
      parsed.fragment || "Hysteria2";

    const configName =
      `${originalName} #${index + 1}`;

    let url;

    try {
      url = new URL(urlStr);
    } catch {
      return null;
    }

    const params =
      Object.fromEntries(
        url.searchParams.entries()
      );

    const getPriorityValue =
      (settingKey, paramKey) => {
        if (
          settings[settingKey] !== undefined &&
          settings[settingKey] !== null &&
          String(settings[settingKey]).trim() !== "" &&
          String(settings[settingKey]).trim().toLowerCase() !== "none"
        ) {
          return String(settings[settingKey]).trim();
        }

        return params[paramKey] || undefined;
      };

    const cleanipValue =
      getPriorityValue(
        "cleanip",
        "cleanip"
      );

    const cleanipList =
      (cleanipValue || "")
        .split(",")
        .map(i => i.trim())
        .filter(Boolean);

    for (const ip of cleanipList) {
      if (!isIP(ip)) {
        return null;
      }
    }

    const finalServer =
      cleanipList[0] ||
      parsed.server;

    if (
      !finalServer ||
      typeof finalServer !== "string"
    ) {
      return null;
    }

    const domainValue =
      getPriorityValue(
        "domain",
        "domain"
      );

    const hostValue =
      getPriorityValue(
        "domain",
        "host"
      ) ||
      domainValue;

    let sniValue =
      getPriorityValue(
        "sni",
        "sni"
      ) ||
      parsed.security?.sni ||
      hostValue ||
      domainValue ||
      parsed.server;

    if (sniValue) {
      sniValue =
        sniValue
          .replace(/^https?:\/\//i, "")
          .replace(/^\[|\]$/g, "")
          .split("/")[0]
          .split("?")[0]
          .split("#")[0]
          .trim();
    }

    const fingerprintValue =
      getPriorityValue(
        "fingerprint",
        "fingerprint"
      ) ||
      parsed.security?.fingerprint ||
      "chrome";

    const alpnValue =
      getPriorityValue(
        "alpn",
        "alpn"
      ) ||
      parsed.security?.alpn;

    const port =
      Number.parseInt(parsed.port, 10);

    if (
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return null;
    }

    const outbound = {
      protocol: "hysteria",
      tag: configName,
      settings: {
        version: 2,
        address: finalServer,
        port: port
      },
      streamSettings: {
        network: "hysteria",
        security: "tls",
        tlsSettings: {
          allowInsecure: false,
          serverName: sniValue
        },
        hysteriaSettings: {
          version: 2,
          auth: parsed.user || ""
        }
      }
    };

    if (
      fingerprintValue &&
      fingerprintValue !== "none"
    ) {
      outbound.streamSettings.tlsSettings.fingerprint =
        fingerprintValue;
    }

    if (
      alpnValue &&
      alpnValue !== "none"
    ) {
      const alpnList =
        String(alpnValue)
          .split(",")
          .map(v => v.trim())
          .filter(Boolean);

      if (alpnList.length > 0) {
        outbound.streamSettings.tlsSettings.alpn =
          alpnList;
      }
    }

    if (
      parsed.options?.obfs &&
      parsed.options?.obfsPassword
    ) {
      outbound.streamSettings.hysteriaSettings.obfs =
        parsed.options.obfs;

      outbound.streamSettings.hysteriaSettings.obfsPassword =
        parsed.options.obfsPassword;
    }

    if (params.up || params.down) {
      outbound.streamSettings.hysteriaSettings.up =
        params.up || "100 Mbps";

      outbound.streamSettings.hysteriaSettings.down =
        params.down || "100 Mbps";
    }

    if (params.ports) {
      outbound.streamSettings.hysteriaSettings.ports =
        params.ports;
    }

    return outbound;
  } catch (e) {
    return null;
  }
}

function vmessToV2RayCustom(vmessUrl, index, settings) {
  try {
    settings = settings || {};

    const data =
      decodeVmessBase64(vmessUrl);

    if (!data) {
      return null;
    }

    const originalName =
      data.ps || "VMess";

    const configName =
      `${originalName} #${index + 1}`;

    const getPriorityValue =
      (settingKey, paramKey) => {
        if (
          settings[settingKey] !== undefined &&
          settings[settingKey] !== null &&
          String(settings[settingKey]).trim() !== "" &&
          String(settings[settingKey]).trim().toLowerCase() !== "none"
        ) {
          return String(settings[settingKey]).trim();
        }

        return data[paramKey] || undefined;
      };

    const cleanipValue =
      getPriorityValue(
        "cleanip",
        "add"
      ) ||
      data.add;

    const cleanipList =
      (cleanipValue || "")
        .split(",")
        .map(ip => ip.trim())
        .filter(Boolean);

    for (const ip of cleanipList) {
      if (!isIP(ip)) {
        return null;
      }
    }

    const finalServer =
      cleanipList[0] ||
      data.add;

    if (
      !finalServer ||
      typeof finalServer !== "string"
    ) {
      return null;
    }

    const domainValue =
      getPriorityValue(
        "domain",
        "host"
      ) ||
      data.host;

    const hostValue =
      getPriorityValue(
        "domain",
        "host"
      ) ||
      domainValue ||
      data.host;

    let sniValue =
      getPriorityValue(
        "sni",
        "sni"
      ) ||
      hostValue ||
      domainValue ||
      data.sni ||
      data.add;

    if (sniValue) {
      sniValue =
        sniValue
          .replace(/^https?:\/\//i, "")
          .replace(/^\[|\]$/g, "")
          .split("/")[0]
          .split("?")[0]
          .split("#")[0]
          .trim();
    }

    const fingerprintValue =
      getPriorityValue(
        "fingerprint",
        "fp"
      ) ||
      data.fp ||
      "chrome";

    const alpnValue =
      getPriorityValue(
        "alpn",
        "alpn"
      ) ||
      data.alpn;

    const networkTypeRaw =
      getPriorityValue(
        "network",
        "net"
      ) ||
      data.net ||
      "tcp";

    const normalizedNetworkTypeRaw =
      String(networkTypeRaw)
        .trim()
        .toLowerCase();

    const validNetworkTypes = new Set([
      "tcp",
      "ws",
      "grpc",
      "h2",
      "http",
      "httpupgrade",
      "splithttp",
      "xhttp"
    ]);

    const networkType =
      validNetworkTypes.has(
        normalizedNetworkTypeRaw
      )
        ? normalizedNetworkTypeRaw
        : "tcp";

    const tlsRaw =
      getPriorityValue(
        "tls",
        "tls"
      );

    const tlsValue =
      tlsRaw
        ? String(tlsRaw)
            .trim()
            .toLowerCase()
        : "";

    const tlsEnabled =
      tlsValue === "tls" ||
      tlsValue === "true" ||
      tlsValue === "on" ||
      (
        tlsValue !== "disabled" &&
        tlsValue !== "false" &&
        tlsValue !== "none" &&
        tlsValue !== "off" &&
        String(data.tls || "").toLowerCase() === "tls"
      );

    const port =
      Number.parseInt(data.port, 10);

    if (
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return null;
    }

    const vmessSecurityAllowed = new Set([
      "auto",
      "aes-128-gcm",
      "chacha20-poly1305",
      "none",
      "zero"
    ]);

    const vmessSecurityRaw =
      data.scy
        ? String(data.scy)
            .trim()
            .toLowerCase()
        : "auto";

    const vmessSecurity =
      vmessSecurityAllowed.has(
        vmessSecurityRaw
      )
        ? vmessSecurityRaw
        : "auto";

    const outbound = {
      protocol: "vmess",
      tag: configName,
      settings: {
        vnext: [
          {
            address: finalServer,
            port: port,
            users: [
              {
                id: data.id,
                alterId:
                  Number.parseInt(data.aid, 10) || 0,
                security: vmessSecurity,
                level: 8
              }
            ]
          }
        ]
      }
    };

    const streamSettings = {
      network: networkType
    };

    if (tlsEnabled) {
      streamSettings.security = "tls";

      streamSettings.tlsSettings = {
        allowInsecure: false,
        serverName: sniValue,
        fingerprint: fingerprintValue
      };

      if (
        alpnValue &&
        String(alpnValue).toLowerCase() !== "none"
      ) {
        const alpnList =
          String(alpnValue)
            .split(",")
            .map(v => v.trim())
            .filter(Boolean);

        if (alpnList.length > 0) {
          streamSettings.tlsSettings.alpn =
            alpnList;
        }
      }
    }

    if (networkType === "ws") {
      const wsPath =
        typeof data.path === "string" &&
        data.path.trim()
          ? normalizeVmessPath(data.path)
          : "/";

      if (wsPath === null) {
        return null;
      }

      streamSettings.wsSettings = {
        path: wsPath,
        headers: {
          Host:
            normalizeVmessHost(
              hostValue ||
              sniValue ||
              finalServer
            )
        }
      };
    } else if (networkType === "h2") {
      streamSettings.httpSettings = {
        host: [
          normalizeVmessHost(
            hostValue ||
            sniValue ||
            finalServer
          )
        ],
        path:
          typeof data.path === "string" &&
          data.path.trim()
            ? normalizeVmessPath(data.path)
            : "/"
      };
    } else if (networkType === "grpc") {
      streamSettings.grpcSettings = {
        serviceName:
          typeof data.path === "string" &&
          data.path.trim()
            ? data.path.trim()
            : "GunService"
      };
    }

    const fragmentSettings = settings.fragment;
    if (fragmentSettings && fragmentSettings.enabled) {
      if (!streamSettings.fragment) {
        streamSettings.fragment = {};
      }

      if (fragmentSettings.packets) {
        streamSettings.fragment.packets = String(fragmentSettings.packets);
      }

      if (fragmentSettings.length) {
        streamSettings.fragment.length = String(fragmentSettings.length);
      }

      if (fragmentSettings.interval) {
        streamSettings.fragment.interval = String(fragmentSettings.interval);
      }

      if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
        streamSettings.fragment.sleep = Number(fragmentSettings.sleep);
      }
    }

    outbound.streamSettings =
      streamSettings;

    return outbound;
  } catch (e) {
    return null;
  }
}

function normalizeVmessHost(value) {
  if (!value || typeof value !== "string") {
    return "";
  }

  return value
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/^\[|\]$/g, "")
    .split("/")[0]
    .split("?")[0]
    .split("#")[0]
    .trim();
}

function normalizeVmessPath(value) {
  if (!value || typeof value !== "string") {
    return "/";
  }

  let path =
    value
      .trim()
      .replace(/^https?:\/\//i, "")
      .replace(/^wss?:\/\//i, "");

  if (!path.startsWith("/")) {
    path = `/${path}`;
  }

  path =
    path
      .split("?")[0]
      .split("#")[0];

  if (
    !path ||
    path === "/"
  ) {
    return "/";
  }

  if (
    path.length > 4096 ||
    /[\u0000-\u001F\u007F]/.test(path)
  ) {
    return null;
  }

  return path;
}

function trojanToV2RayCustom(trojanUrl, index, settings) {
  try {
    settings = settings || {};

    const parsed =
      parseConfig(trojanUrl);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "trojan"
    ) {
      return null;
    }

    const originalName =
      parsed.fragment || "Trojan";

    const configName =
      `${originalName} #${index + 1}`;

    let url;

    try {
      url = new URL(trojanUrl);
    } catch {
      return null;
    }

    const params =
      Object.fromEntries(
        url.searchParams.entries()
      );

    const getPriorityValue =
      (settingKey, paramKey) => {
        if (
          settings[settingKey] !== undefined &&
          settings[settingKey] !== null &&
          String(settings[settingKey]).trim() !== "" &&
          String(settings[settingKey]).trim().toLowerCase() !== "none"
        ) {
          return String(settings[settingKey]).trim();
        }

        return params[paramKey] || undefined;
      };

    const cleanipValue =
      getPriorityValue(
        "cleanip",
        "cleanip"
      );

    const cleanipList =
      (cleanipValue || "")
        .split(",")
        .map(ip => ip.trim())
        .filter(Boolean);

    for (const ip of cleanipList) {
      if (!isIP(ip)) {
        return null;
      }
    }

    const finalServer =
      cleanipList[0] ||
      parsed.server;

    if (
      !finalServer ||
      typeof finalServer !== "string"
    ) {
      return null;
    }

    const domainValue =
      getPriorityValue(
        "domain",
        "domain"
      );

    const hostValue =
      getPriorityValue(
        "domain",
        "host"
      ) ||
      domainValue;

    let sniValue =
      getPriorityValue(
        "sni",
        "sni"
      ) ||
      parsed.security?.sni ||
      hostValue ||
      domainValue ||
      parsed.transport?.host ||
      parsed.server;

    if (sniValue) {
      sniValue =
        sniValue
          .replace(/^https?:\/\//i, "")
          .replace(/^\[|\]$/g, "")
          .split("/")[0]
          .split("?")[0]
          .split("#")[0]
          .trim();
    }

    const fingerprintValue =
      getPriorityValue(
        "fingerprint",
        "fp"
      ) ||
      parsed.security?.fingerprint ||
      "chrome";

    const alpnValue =
      getPriorityValue(
        "alpn",
        "alpn"
      ) ||
      parsed.security?.alpn;

    const networkTypeRaw =
      getPriorityValue(
        "network",
        "type"
      ) ||
      parsed.transport?.type ||
      "tcp";

    const normalizedNetworkTypeRaw =
      String(networkTypeRaw)
        .trim()
        .toLowerCase();

    const validNetworkTypes = new Set([
      "tcp",
      "ws",
      "grpc",
      "http",
      "h2",
      "httpupgrade",
      "splithttp",
      "xhttp"
    ]);

    const networkType =
      validNetworkTypes.has(
        normalizedNetworkTypeRaw
      )
        ? normalizedNetworkTypeRaw
        : "tcp";

    const port =
      Number.parseInt(parsed.port, 10);

    if (
      !Number.isInteger(port) ||
      port < 1 ||
      port > 65535
    ) {
      return null;
    }

    const outbound = {
      protocol: "trojan",
      tag: configName,
      settings: {
        servers: [
          {
            address: finalServer,
            port: port,
            password: parsed.user || "",
            level: 8
          }
        ]
      }
    };

    const streamSettings = {
      network: networkType,
      security: "tls",
      tlsSettings: {
        allowInsecure: false,
        serverName: sniValue,
        fingerprint: fingerprintValue
      }
    };

    if (
      alpnValue &&
      String(alpnValue).toLowerCase() !== "none"
    ) {
      const alpnList =
        String(alpnValue)
          .split(",")
          .map(v => v.trim())
          .filter(Boolean);

      if (alpnList.length > 0) {
        streamSettings.tlsSettings.alpn =
          alpnList;
      }
    }

    if (networkType === "ws") {
      const wsPath =
        normalizeVmessPath(
          parsed.transport?.path ||
          "/"
        );

      if (wsPath === null) {
        return null;
      }

      streamSettings.wsSettings = {
        path: wsPath,
        headers: {
          Host:
            normalizeVmessHost(
              hostValue ||
              sniValue ||
              finalServer
            )
        }
      };
    } else if (networkType === "grpc") {
      const serviceName =
        parsed.transport?.serviceName ||
        "GunService";

      if (
        typeof serviceName !== "string" ||
        !serviceName.trim() ||
        serviceName.length > 256
      ) {
        return null;
      }

      streamSettings.grpcSettings = {
        serviceName:
          serviceName.trim()
      };
    } else if (
      networkType === "http" ||
      networkType === "h2"
    ) {
      const httpHost =
        normalizeVmessHost(
          hostValue ||
          sniValue ||
          finalServer
        );

      if (!httpHost) {
        return null;
      }

      const httpPath =
        normalizeVmessPath(
          parsed.transport?.path ||
          "/"
        );

      if (httpPath === null) {
        return null;
      }

      streamSettings.httpSettings = {
        host: [httpHost],
        path: httpPath
      };
    }

    const fragmentSettings = settings.fragment;
    if (fragmentSettings && fragmentSettings.enabled) {
      if (!streamSettings.fragment) {
        streamSettings.fragment = {};
      }

      if (fragmentSettings.packets) {
        streamSettings.fragment.packets = String(fragmentSettings.packets);
      }

      if (fragmentSettings.length) {
        streamSettings.fragment.length = String(fragmentSettings.length);
      }

      if (fragmentSettings.interval) {
        streamSettings.fragment.interval = String(fragmentSettings.interval);
      }

      if (fragmentSettings.sleep !== undefined && fragmentSettings.sleep !== null && fragmentSettings.sleep !== "") {
        streamSettings.fragment.sleep = Number(fragmentSettings.sleep);
      }
    }

    outbound.streamSettings =
      streamSettings;

    return outbound;
  } catch (e) {
    return null;
  }
}

function generateV2RayCustomConfig(configs, settings, lineage = new Map()) {
  settings = settings || {};

  const outbounds = [];
  const outboundTags = [];
  let hasFragment = false;

  configs.forEach((config, index) => {
    try {
      const parsed = parseConfig(config);

      if (!parsed || !parsed.valid) {
        return;
      }

      let v2rayConfig = null;

      if (parsed.protocol === "vless") {
        v2rayConfig = vlessToV2RayCustom(config, index, settings);

        if (v2rayConfig) {
          if (settings.fragment && settings.fragment.enabled) {
            hasFragment = true;
          }
        }
      } else if (parsed.protocol === "ss") {
        v2rayConfig = ssToV2RayCustom(config, index, settings);

        if (v2rayConfig) {
          if (settings.fragment && settings.fragment.enabled) {
            hasFragment = true;
          }
        }
      } else if (parsed.protocol === "hysteria2") {
        v2rayConfig = hysteria2ToV2RayCustom(config, index, settings);
      } else if (parsed.protocol === "vmess") {
        v2rayConfig = vmessToV2RayCustom(config, index, settings);

        if (v2rayConfig) {
          if (settings.fragment && settings.fragment.enabled) {
            hasFragment = true;
          }
        }
      } else if (parsed.protocol === "trojan") {
        v2rayConfig = trojanToV2RayCustom(config, index, settings);

        if (v2rayConfig) {
          if (settings.fragment && settings.fragment.enabled) {
            hasFragment = true;
          }
        }
      }

      if (!v2rayConfig) {
        return;
      }

      const metadata = lineage.get(String(config));

      if (metadata && typeof metadata === "object") {
        if (metadata.source) {
          v2rayConfig["_source"] = String(metadata.source);
        }

        if (Array.isArray(metadata.sources) && metadata.sources.length) {
          v2rayConfig["_sources"] = metadata.sources.map(String);
        }
      }

      outbounds.push(v2rayConfig);
      outboundTags.push(v2rayConfig.tag);
    } catch (e) {
      // skip invalid config
    }
  });

  const fragmentOutbound = {
    protocol: "freedom",
    tag: "fragment",
    settings: {}
  };

  const fragmentSettings = settings.fragment;

  if (fragmentSettings && fragmentSettings.enabled) {
    fragmentOutbound.settings.fragment = {
      packets: fragmentSettings.packets || "2-4",
      length: fragmentSettings.length || "80-150",
      interval: fragmentSettings.interval || "20-40"
    };

    if (
      fragmentSettings.sleep !== undefined &&
      fragmentSettings.sleep !== null &&
      fragmentSettings.sleep !== ""
    ) {
      fragmentOutbound.settings.fragment.sleep = Number(fragmentSettings.sleep);
    }
  }

  if (outboundTags.length === 0) {
    return {
      log: {
        loglevel: "warning"
      },
      version: {
        min: "1.8.0"
      },
      remarks: "Arista_Panel",
      dns: {
        servers: [
          "https://dns.google/dns-query",
          "https://cloudflare-dns.com/dns-query",
          {
            address: "1.1.1.2",
            domains: [
              "domain:ir",
              "geosite:category-ir"
            ],
            skipFallback: true,
            tag: "domestic-dns"
          }
        ]
      },
      fakedns: [
        {
          ipPool: "198.18.0.0/15",
          poolSize: 10000
        }
      ],
      inbounds: [
        {
          port: 10808,
          protocol: "socks",
          settings: {
            auth: "noauth",
            udp: true,
            userLevel: 8
          },
          sniffing: {
            destOverride: [
              "http",
              "tls",
              "fakedns"
            ],
            enabled: true,
            routeOnly: false
          },
          tag: "socks"
        }
      ],
      outbounds: [
        {
          protocol: "freedom",
          tag: "direct",
          settings: {}
        },
        {
          protocol: "freedom",
          tag: "dns-out",
          settings: {}
        }
      ],
      policy: {
        levels: {
          "8": {
            connIdle: 300,
            downlinkOnly: 1,
            handshake: 4,
            uplinkOnly: 1
          }
        },
        system: {
          statsOutboundUplink: true,
          statsOutboundDownlink: true
        }
      },
      routing: {
        domainStrategy: "AsIs",
        rules: [
          {
            inboundTag: [
              "socks"
            ],
            outboundTag: "dns-out",
            port: "53",
            type: "field"
          },
          {
            ip: [
              "geoip:private"
            ],
            outboundTag: "direct",
            type: "field"
          },
          {
            domain: [
              "geosite:private"
            ],
            outboundTag: "direct",
            type: "field"
          },
          {
            domain: [
              "domain:ir",
              "geosite:category-ir"
            ],
            outboundTag: "direct",
            type: "field"
          },
          {
            ip: [
              "geoip:ir"
            ],
            outboundTag: "direct",
            type: "field"
          },
          {
            inboundTag: [
              "domestic-dns"
            ],
            outboundTag: "direct",
            type: "field"
          },
          {
            outboundTag: "direct",
            type: "field"
          }
        ]
      }
    };
  }

  const proxyOutbounds = outbounds.map(outbound => {
    const tag = outbound.tag;

    if (tag && !tag.startsWith("proxy-")) {
      outbound.tag = `proxy-${tag}`;
    }

    return outbound;
  });

  const proxyTags = proxyOutbounds.map(o => o.tag);

  const allOutbounds = [...proxyOutbounds];

  if (hasFragment) {
    allOutbounds.push(fragmentOutbound);
  }

  allOutbounds.push({
    protocol: "freedom",
    tag: "direct",
    settings: {}
  });

  allOutbounds.push({
    protocol: "freedom",
    tag: "dns-out",
    settings: {}
  });

  const baseConfig = {
    log: {
      loglevel: "warning"
    },
    version: {
      min: "1.8.0"
    },
    remarks: "Arista_Panel",
    dns: {
      servers: [
        "https://dns.google/dns-query",
        "https://cloudflare-dns.com/dns-query",
        {
          address: "1.1.1.2",
          domains: [
            "domain:ir",
            "geosite:category-ir"
          ],
          skipFallback: true,
          tag: "domestic-dns"
        }
      ]
    },
    fakedns: [
      {
        ipPool: "198.18.0.0/15",
        poolSize: 10000
      }
    ],
    inbounds: [
      {
        port: 10808,
        protocol: "socks",
        settings: {
          auth: "noauth",
          udp: true,
          userLevel: 8
        },
        sniffing: {
          destOverride: [
            "http",
            "tls",
            "fakedns"
          ],
          enabled: true,
          routeOnly: false
        },
        tag: "socks"
      }
    ],
    outbounds: allOutbounds,
    policy: {
      levels: {
        "8": {
          connIdle: 300,
          downlinkOnly: 1,
          handshake: 4,
          uplinkOnly: 1
        }
      },
      system: {
        statsOutboundUplink: true,
        statsOutboundDownlink: true
      }
    },
    routing: {
      domainStrategy: "AsIs",
      rules: [
        {
          inboundTag: [
            "socks"
          ],
          outboundTag: "dns-out",
          port: "53",
          type: "field"
        },
        {
          ip: [
            "geoip:private"
          ],
          outboundTag: "direct",
          type: "field"
        },
        {
          domain: [
            "geosite:private"
          ],
          outboundTag: "direct",
          type: "field"
        },
        {
          domain: [
            "domain:ir",
            "geosite:category-ir"
          ],
          outboundTag: "direct",
          type: "field"
        },
        {
          ip: [
            "geoip:ir"
          ],
          outboundTag: "direct",
          type: "field"
        },
        {
          inboundTag: [
            "domestic-dns"
          ],
          outboundTag: "direct",
          type: "field"
        }
      ]
    }
  };

  if (proxyTags.length > 0) {
    baseConfig.routing.balancers = [
      {
        selector: [
          "proxy-"
        ],
        strategy: {
          type: "leastPing"
        },
        tag: "proxy-round"
      }
    ];

    baseConfig.observatory = {
      enableConcurrency: true,
      probeInterval: "3m",
      probeUrl: "https://www.gstatic.com/generate_204",
      subjectSelector: [
        "proxy-"
      ]
    };

    baseConfig.routing.rules.push({
      balancerTag: "proxy-round",
      network: "tcp,udp",
      type: "field"
    });
  } else {
    baseConfig.routing.rules.push({
      outboundTag: "direct",
      type: "field"
    });
  }

  return baseConfig;
}

function vlessToClashMeta(urlStr, index, settings) {
  try {
    const parsed = parseConfig(urlStr);
    if (!parsed || !parsed.valid || parsed.protocol !== "vless") return null;

    const originalName = parsed.fragment || "VLESS";
    const configName = `${originalName} #${index + 1}`;

    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return null;
    }

    const params = url.searchParams;

    const getParam = (...keys) => {
      for (const key of keys) {
        const value = params.get(key);
        if (value !== null && value !== "") return value.trim();
      }
      return undefined;
    };

    const getPriorityValue = (settingKey, ...paramKeys) => {
      if (
        settings &&
        settings[settingKey] &&
        settings[settingKey] !== "none"
      ) {
        return settings[settingKey];
      }

      return getParam(...paramKeys);
    };

    const getBoolPriorityValue = (settingKey, ...paramKeys) => {
      const value = getPriorityValue(settingKey, ...paramKeys);

      if (value === "enabled" || value === "true") return true;
      if (value === "disabled" || value === "false") return false;

      return undefined;
    };

    const isValidRealityPublicKey = value => {
      if (!value || typeof value !== "string") {
        return false;
      }

      const key = value.trim();

      if (!/^[A-Za-z0-9_-]+$/.test(key)) {
        return false;
      }

      if (key.length !== 43) {
        return false;
      }

      try {
        let base64 = key
          .replace(/-/g, "+")
          .replace(/_/g, "/");

        while (base64.length % 4 !== 0) {
          base64 += "=";
        }

        const decoded = atob(base64);

        return decoded.length === 32;
      } catch {
        return false;
      }
    };

    const isValidRealityShortId = value => {
      if (!value || typeof value !== "string") {
        return true;
      }

      const shortId = value.trim();

      if (!shortId) {
        return true;
      }

      return (
        /^[0-9a-fA-F]+$/.test(shortId) &&
        shortId.length <= 16 &&
        shortId.length % 2 === 0
      );
    };

    const networkType =
      getPriorityValue("network", "type") ||
      parsed.transport?.type ||
      "tcp";

    const tlsValue = getBoolPriorityValue("tls", "security", "tls");
    const tlsEnabled = tlsValue !== false;

    const udpValue = getBoolPriorityValue("udp", "udp");
    const udpEnabled = udpValue !== false;

    const cleanipValue = getPriorityValue("cleanip", "cleanip");

    const cleanipList = (cleanipValue || "")
      .split(",")
      .map(ip => ip.trim())
      .filter(Boolean);

    const finalServer = cleanipList[0] || parsed.server;

    const domainValue =
      getPriorityValue("domain", "domain") ||
      getParam("host");

    const hostValue =
      getPriorityValue("domain", "host") ||
      domainValue ||
      parsed.transport?.host ||
      "";

    const sniValue =
      getPriorityValue("sni", "sni") ||
      parsed.security?.sni ||
      hostValue ||
      parsed.transport?.host ||
      parsed.server;

    let finalSni = sniValue;

    if (!finalSni || isIP(finalSni)) {
      finalSni =
        domainValue ||
        hostValue ||
        parsed.transport?.host ||
        parsed.server ||
        "cloudflare.com";
    }

    const fingerprintValue =
      getPriorityValue("fingerprint", "fp", "fingerprint") ||
      parsed.security?.fingerprint ||
      "chrome";

    const alpnValue =
      getPriorityValue("alpn", "alpn") ||
      parsed.security?.alpn;

    const uuidValue =
      parsed.uuid?.value ||
      parsed.user ||
      getParam("uuid") ||
      "";

    if (!isValidUUID(uuidValue)) {
      return null;
    }

    const config = {
      name: configName,
      type: "vless",
      server: finalServer,
      port: parseInt(parsed.port) || 443,
      uuid: uuidValue,
      network: networkType,
      tls: tlsEnabled,
      udp: udpEnabled,
      "skip-cert-verify": false,
      "tcp-fast-open": true,
      servername: finalSni,
      "client-fingerprint": fingerprintValue,
      "packet-encoding": "xudp"
    };

    if (parsed.security?.flow) {
      config.flow = parsed.security.flow;
    }

    if (settings?.fragment?.enabled) {
      config.fragment = {
        enabled: true,
        packets: settings.fragment.packets || "2-4",
        length: settings.fragment.length || "80-150",
        interval: settings.fragment.interval || "20-40",
        sleep: parseInt(settings.fragment.sleep || "20")
      };
    }

    if (alpnValue && alpnValue !== "none") {
      config.alpn = alpnValue
        .split(",")
        .map(v => v.trim())
        .filter(Boolean);
    } else if (tlsEnabled) {
      config.alpn = ["h2", "http/1.1"];
    }

    if (networkType === "ws") {
      const wsPath =
        parsed.transport?.path ||
        getParam("path") ||
        "/";

      config["ws-opts"] = {
        path: wsPath,
        headers: {
          Host: hostValue || finalSni
        }
      };

      const earlyData =
        getParam("ed", "max-early-data");

      if (earlyData) {
        config["ws-opts"]["max-early-data"] =
          parseInt(earlyData) || 2048;

        config["ws-opts"]["early-data-header-name"] =
          getParam("eh", "early-data-header-name") ||
          "Sec-WebSocket-Protocol";
      }
    }

    if (networkType === "grpc") {
      config["grpc-opts"] = {
        "grpc-service-name":
          parsed.transport?.serviceName ||
          getParam("serviceName", "service-name") ||
          "GunService"
      };
    }

    if (networkType === "http") {
      config["http-opts"] = {
        method: getParam("method") || "GET",
        path: [
          parsed.transport?.path ||
          getParam("path") ||
          "/"
        ],
        headers: {
          Host: [
            hostValue || finalSni
          ]
        }
      };
    }

    if (networkType === "xhttp") {
      const xhttpPath =
        getParam("path") ||
        parsed.transport?.path ||
        "/";

      const xhttpMode =
        getParam("mode") ||
        parsed.transport?.mode;

      config["xhttp-opts"] = {
        path: xhttpPath
      };

      if (hostValue) {
        config["xhttp-opts"].headers = {
          Host: hostValue
        };
      }

      if (xhttpMode) {
        config["xhttp-opts"].mode = xhttpMode;
      }
    }

    const realityEnabled =
      parsed.security?.reality ||
      getParam("security") === "reality";

    if (realityEnabled) {
      const publicKey =
        parsed.security?.publicKey ||
        getParam("pbk", "public-key", "publicKey") ||
        "";

      const shortId =
        parsed.security?.shortId ||
        getParam("sid", "short-id", "shortId") ||
        "";

      if (!isValidRealityPublicKey(publicKey)) {
        return null;
      }

      if (shortId && !isValidRealityShortId(shortId)) {
        return null;
      }

      config["reality-opts"] = {
        "public-key": publicKey.trim(),
        "short-id": shortId
          ? shortId.trim().toLowerCase()
          : ""
      };
    }

    return config;
  } catch (e) {
    return null;
  }
}

function ssToClashMeta(ssUrl, index, settings) {
  try {
    const parsed = parseConfig(ssUrl);
    if (!parsed || !parsed.valid || parsed.protocol !== "ss") return null;
    if (!parsed.authentication.method || !parsed.authentication.password) return null;

    const allowedCiphers = [
      "aes-128-gcm",
      "aes-256-gcm",
      "chacha20-ietf-poly1305",
      "chacha20-poly1305",
      "aes-128-cfb",
      "aes-256-cfb",
      "chacha20",
      "chacha20-ietf",
      "2022-blake3-aes-128-gcm",
      "2022-blake3-aes-256-gcm"
    ];
    const cipher = allowedCiphers.includes(parsed.authentication.method) ? parsed.authentication.method : null;
    if (!cipher) return null;

    const originalName = parsed.fragment || "Shadowsocks";
    const configName = `${originalName} #${index + 1}`;

    const cleanipList = getCleanIPList(settings);
    const server = cleanipList.length > 0 ? cleanipList[0] : parsed.server;

    return {
      name: configName,
      type: "ss",
      server: server,
      port: parseInt(parsed.port) || 443,
      cipher: cipher,
      password: parsed.authentication.password,
      udp: true,
      "tcp-fast-open": true
    };
  } catch (e) {
    return null;
  }
}

function hysteria2ToClashMeta(urlStr, index, settings) {
  try {
    const parsed = parseConfig(urlStr);
    if (!parsed || !parsed.valid || parsed.protocol !== "hysteria2") return null;

    const originalName = parsed.fragment || "Hysteria2";
    const configName = `${originalName} #${index + 1}`;

    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return null;
    }
    const params = Object.fromEntries(url.searchParams.entries());

    const getPriorityValue = (settingKey, paramKey) => {
      if (settings[settingKey] && settings[settingKey] !== "none") {
        return settings[settingKey];
      }
      return params[paramKey] || undefined;
    };

    const cleanipValue = getPriorityValue("cleanip", "cleanip");
    const cleanipList = (cleanipValue || "")
      .split(",")
      .map(ip => ip.trim())
      .filter(Boolean);
    const finalServer = cleanipList[0] || parsed.server;

    const domainValue = getPriorityValue("domain", "domain");
    const hostValue = getPriorityValue("domain", "host") || domainValue;
    const sniValue = getPriorityValue("sni", "sni") || parsed.security.sni || hostValue || domainValue || parsed.server;
    const fingerprintValue = getPriorityValue("fingerprint", "fingerprint") || parsed.security.fingerprint || "chrome";
    const alpnValue = getPriorityValue("alpn", "alpn") || parsed.security.alpn;
    const networkType = getPriorityValue("network", "type") || parsed.transport.type;

    const config = {
      name: configName,
      type: "hysteria2",
      server: finalServer,
      port: parseInt(parsed.port) || 443,
      password: parsed.user || "",
      sni: sniValue,
      "skip-cert-verify": false,
      "fast-open": true,
      "client-fingerprint": fingerprintValue
    };

    if (alpnValue && alpnValue !== "none") {
      config.alpn = alpnValue.split(",").map(v => v.trim());
    }

    if (networkType && networkType !== "none" && networkType !== "tcp" && networkType !== "udp") {
      if (networkType === "grpc") {
        config["grpc-opts"] = {
          "grpc-service-name": parsed.transport.serviceName || "GunService"
        };
      }
    }

    if (parsed.options.obfs && parsed.options.obfsPassword) {
      config.obfs = parsed.options.obfs;
      config["obfs-password"] = parsed.options.obfsPassword;
    }

    if (params.up || params.down) {
      config.up = params.up || "100 Mbps";
      config.down = params.down || "100 Mbps";
    }
    if (params.ports) {
      config.ports = params.ports;
    }

    return config;
  } catch (e) {
    return null;
  }
}

function vmessToClashMeta(vmessUrl, index, settings) {
  try {
    const data = decodeVmessBase64(vmessUrl);
    if (!data) return null;

    const sanitize = str =>
      (str || "")
        .toString()
        .replace(/[\u0000-\u001F\u007F-\u009F]/g, "")
        .replace(/[^\x20-\x7E\u0600-\u06FF]/g, "")
        .replace(/\s+/g, " ")
        .trim();

    const originalName = sanitize(data.ps || "VMess");
    const configName = `${originalName} #${index + 1}`;

    const getPriorityValue = (settingKey, paramKey) => {
      if (settings[settingKey] && settings[settingKey] !== "none") {
        return settings[settingKey];
      }
      return data[paramKey] || undefined;
    };

    const cleanipValue = getPriorityValue("cleanip", "add") || data.add;
    const cleanipList = (cleanipValue || "")
      .split(",")
      .map(ip => ip.trim())
      .filter(Boolean);

    const finalServer = cleanipList[0] || data.add;
    const domainValue = getPriorityValue("domain", "host") || data.host;
    const hostValue = getPriorityValue("domain", "host") || domainValue || data.host;
    const sniValue = getPriorityValue("sni", "sni") || hostValue || domainValue || data.sni || data.add;

    const fingerprintValue = getPriorityValue("fingerprint", "fp") || data.fp || "chrome";
    const alpnValue = getPriorityValue("alpn", "alpn") || data.alpn;
    const networkType = getPriorityValue("network", "net") || data.net || "tcp";
    const tlsValue = getPriorityValue("tls", "tls");
    const tlsEnabled =
      tlsValue === "tls" ||
      tlsValue === "true" ||
      tlsValue === "on" ||
      (
        tlsValue !== "disabled" &&
        tlsValue !== "false" &&
        tlsValue !== "none" &&
        tlsValue !== "off" &&
        String(data.tls || "").toLowerCase() === "tls"
      );

    const config = {
      name: configName,
      type: "vmess",
      server: finalServer,
      port: parseInt(data.port) || 443,
      uuid: data.id,
      alterId: parseInt(data.aid) || 0,
      cipher: data.scy || "auto",
      network: networkType,
      tls: tlsEnabled,
      udp: true,
      "skip-cert-verify": false,
      "tcp-fast-open": true,
      servername: sniValue,
      "client-fingerprint": fingerprintValue
    };

    if (alpnValue && alpnValue !== "none") {
      config.alpn = alpnValue.split(",").map(v => v.trim());
    }

    if (networkType === "ws") {
      config["ws-opts"] = {
        path: data.path || "/",
        headers: {
          Host: hostValue || sniValue || finalServer
        }
      };
    }

    if (networkType === "h2") {
      config["h2-opts"] = {
        host: [hostValue || sniValue || finalServer],
        path: data.path || "/"
      };
    }

    if (networkType === "grpc") {
      config["grpc-opts"] = {
        "grpc-service-name": data.path || "GunService"
      };
    }

    return config;
  } catch (e) {
    return null;
  }
}

function trojanToClashMeta(trojanUrl, index, settings) {
  try {
    const parsed = parseConfig(trojanUrl);
    if (!parsed || !parsed.valid || parsed.protocol !== "trojan") return null;

    const originalName = parsed.fragment || "Trojan";
    const configName = `${originalName} #${index + 1}`;

    let url;
    try {
      url = new URL(trojanUrl);
    } catch {
      return null;
    }
    const params = Object.fromEntries(url.searchParams.entries());

    const getPriorityValue = (settingKey, paramKey) => {
      if (settings[settingKey] && settings[settingKey] !== "none") {
        return settings[settingKey];
      }
      return params[paramKey] || undefined;
    };

    const cleanipValue = getPriorityValue("cleanip", "cleanip");
    const cleanipList = (cleanipValue || "")
      .split(",")
      .map(ip => ip.trim())
      .filter(Boolean);

    const finalServer = cleanipList[0] || parsed.server;
    const domainValue = getPriorityValue("domain", "domain");
    const hostValue = getPriorityValue("domain", "host") || domainValue;
    const sniValue = getPriorityValue("sni", "sni") || parsed.security.sni || hostValue || domainValue || parsed.transport.host || parsed.server;

    const fingerprintValue = getPriorityValue("fingerprint", "fp") || parsed.security.fingerprint || "chrome";
    const alpnValue = getPriorityValue("alpn", "alpn") || parsed.security.alpn;
    const networkType = getPriorityValue("network", "type") || parsed.transport.type || "tcp";

    const config = {
      name: configName,
      type: "trojan",
      server: finalServer,
      port: parseInt(parsed.port) || 443,
      password: parsed.user,
      network: networkType,
      udp: true,
      "skip-cert-verify": false,
      "tcp-fast-open": true,
      servername: sniValue,
      "client-fingerprint": fingerprintValue
    };

    if (alpnValue && alpnValue !== "none") {
      config.alpn = alpnValue.split(",").map(v => v.trim());
    }

    if (networkType === "grpc") {
      config["grpc-opts"] = {
        "grpc-service-name": parsed.transport.serviceName || "GunService"
      };
    }

    if (networkType === "ws") {
      config["ws-opts"] = {
        path: parsed.transport.path || "/",
        headers: {
          Host: sniValue
        }
      };
    }

    return config;
  } catch (e) {
    return null;
  }
}

function generateClashMetaConfig(configs, settings, lineage = new Map()) {
  const proxies = configs.map((config, index) => {
    try {
      const parsed = parseConfig(config);
      if (!parsed || !parsed.valid) return null;

      let proxy = null;

      if (parsed.protocol === "vless") {
        proxy = vlessToClashMeta(config, index, settings);
      } else if (parsed.protocol === "ss") {
        proxy = ssToClashMeta(config, index, settings);
      } else if (parsed.protocol === "hysteria2") {
        proxy = hysteria2ToClashMeta(config, index, settings);
      } else if (parsed.protocol === "vmess") {
        proxy = vmessToClashMeta(config, index, settings);
      } else if (parsed.protocol === "trojan") {
        proxy = trojanToClashMeta(config, index, settings);
      }

      if (!proxy) {
        return null;
      }

      const metadata = lineage.get(String(config));

      if (metadata && typeof metadata === "object") {
        const shortMap = {
          telegram: "TG",
          github: "GH",
          mixed: "MX"
        };

        const shortSource =
          shortMap[metadata.source] ||
          metadata.source;

        if (shortSource) {
          proxy.name = `[${shortSource}] ${proxy.name}`;
        }

        if (Array.isArray(metadata.sources) && metadata.sources.length) {
          proxy["x-sources"] = metadata.sources.map(String);
        }
      }

      return proxy;
    } catch (e) {
      return null;
    }
  }).filter(config => config !== null);

  if (proxies.length === 0) {
    return {
      "mixed-port": 7890,
      "ipv6": false,
      "allow-lan": true,
      "mode": "rule",
      "log-level": "warning",
      "proxies": [],
      "proxy-groups": [],
      "rules": ["MATCH,DIRECT"]
    };
  }

  const proxyNames = proxies.map(p => p.name);

  const useIPv6 = settings.ipver === "ipv6" || false;

  const clashConfig = {
    "mixed-port": 7890,
    "ipv6": useIPv6,
    "allow-lan": true,
    "mode": "rule",
    "log-level": "warning",
    "unified-delay": false,
    "tcp-concurrent": true,
    "geo-auto-update": true,
    "geo-update-interval": 168,
    "external-controller": "127.0.0.1:9090",
    "external-controller-cors": {
      "allow-origins": ["*"],
      "allow-private-network": true
    },
    "external-ui": "ui",
    "external-ui-url": "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip",
    "profile": {
      "store-selected": true,
      "store-fake-ip": true
    },

    "dns": {
      "enable": true,
      "respect-rules": true,
      "use-system-hosts": false,
      "listen": "0.0.0.0:1053",
      "ipv6": useIPv6,
      "nameserver": settings.dns && settings.dns !== 'none'
        ? settings.dns.split(',').map(d => d.trim().includes('#') ? d.trim() : d.trim() + '#DIRECT')
        : ["https://8.8.8.8/dns-query#DIRECT", "https://1.1.1.1/dns-query#DIRECT"],
      "proxy-server-nameserver": settings.direct && settings.direct !== 'none'
        ? settings.direct.split(',').map(d => d.trim().includes('#') ? d.trim() : d.trim() + '#DIRECT')
        : ["8.8.8.8#DIRECT"],
      "direct-nameserver": settings.direct && settings.direct !== 'none'
        ? settings.direct.split(',').map(d => d.trim().includes('#') ? d.trim() : d.trim() + '#DIRECT')
        : ["8.8.8.8#DIRECT"],
      "direct-nameserver-follow-policy": true,
      "enhanced-mode": "fake-ip",
      "fake-ip-range": "198.18.0.1/16",
      "fake-ip-filter": [
        "*.lan",
        "*.local",
        "*.localhost",
        "*.ir",
        "*.test",
        "*.localdomain",
        "*.home",
        "*.internal"
      ]
    },

    "tun": {
      "enable": true,
      "stack": useIPv6 ? "mixed" : "gvisor",
      "auto-route": true,
      "strict-route": true,
      "auto-detect-interface": true,
      "dns-hijack": ["any:53", "tcp://any:53"],
      "mtu": 9000
    },

    "sniffer": {
      "enable": true,
      "force-dns-mapping": true,
      "parse-pure-ip": true,
      "override-destination": true,
      "sniff": {
        "HTTP": {
          "ports": [80, 8080]
        },
        "TLS": {
          "ports": [443, 8443]
        }
      }
    },

    "proxies": proxies,

    "proxy-groups": [
      {
        "name": "Proxy Select",
        "type": "select",
        "proxies": ["Auto Select", ...proxyNames, "DIRECT"]
      },
      {
        "name": "Auto Select",
        "type": "url-test",
        "proxies": proxyNames,
        "url": "http://www.gstatic.com/generate_204",
        "interval": 600,
        "tolerance": 150
      }
    ],

    "rules": [
      "DOMAIN,cp.cloudflare.com,Auto Select",
      "DOMAIN-SUFFIX,cdn.ir,DIRECT",
      "DOMAIN-SUFFIX,aparat.com,DIRECT",
      "DOMAIN-SUFFIX,digikala.com,DIRECT",
      "DOMAIN-SUFFIX,divar.ir,DIRECT",
      "DOMAIN-SUFFIX,snapp.ir,DIRECT",
      "DOMAIN-SUFFIX,torob.com,DIRECT",
      "DOMAIN-SUFFIX,bamilo.com,DIRECT",
      "DOMAIN-SUFFIX,alibaba.ir,DIRECT",
      "DOMAIN-SUFFIX,ban.ir,DIRECT",
      "DOMAIN-KEYWORD,telegram,Auto Select",
      "DOMAIN-SUFFIX,t.me,Auto Select",
      "DOMAIN-SUFFIX,telegram.org,Auto Select",
      "DOMAIN-SUFFIX,google.com,Auto Select",
      "DOMAIN-SUFFIX,youtube.com,Auto Select",
      "DOMAIN-SUFFIX,github.com,Auto Select",
      "DOMAIN-SUFFIX,instagram.com,Auto Select",
      "DOMAIN-SUFFIX,twitter.com,Auto Select",
      "DOMAIN-SUFFIX,whatsapp.com,Auto Select",
      "GEOIP,IR,DIRECT",
      "MATCH,Proxy Select"
    ],

    "ntp": {
      "enable": true,
      "server": "time.cloudflare.com",
      "port": 123,
      "interval": 30
    }
  };

  return clashConfig;
}

function normalizeAlpn(value) {
  if (Array.isArray(value)) {
    value = value.join(",");
  }

  if (typeof value !== "string" || !value.trim()) {
    return [];
  }

  const allowed = new Set([
    "h2",
    "http/1.1",
    "http/1.0",
    "h3",
    "h3-29",
    "h3-30",
    "h3-31",
    "h3-32",
    "h3-33"
  ]);

  const tokens = value
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .split(/[,;\s|]+/)
    .map(v => v.trim().toLowerCase())
    .filter(Boolean);

  return [...new Set(tokens.filter(v => allowed.has(v)))];
}

function getSetting(settings, key) {
  if (!settings || typeof settings !== "object") {
    return undefined;
  }

  const value = settings[key];

  if (
    value === undefined ||
    value === null ||
    value === "" ||
    String(value).trim().toLowerCase() === "none"
  ) {
    return undefined;
  }

  return String(value).trim();
}

function getParamValue(params, ...keys) {
  if (!params) return undefined;

  for (const key of keys) {
    const value = params instanceof URLSearchParams
      ? params.get(key)
      : params[key];

    if (value !== undefined && value !== null && String(value).trim() !== "") {
      return String(value).trim();
    }
  }

  return undefined;
}

function getPriorityValue(settings, params, settingKey, ...paramKeys) {
  const settingValue = getSetting(settings, settingKey);

  if (settingValue !== undefined) {
    return settingValue;
  }

  return getParamValue(params, ...paramKeys);
}

function normalizeHostname(value) {
  if (typeof value !== "string") {
    return "";
  }

  let host = value.trim();

  if (!host) return "";

  host = host
    .replace(/^https?:\/\//i, "")
    .replace(/^wss?:\/\//i, "")
    .split("/")[0]
    .split("?")[0]
    .split("#")[0]
    .split("@").pop()
    .trim();

  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }

  if (host.includes(":") && !isIP(host)) {
    const colonCount = (host.match(/:/g) || []).length;

    if (colonCount === 1) {
      host = host.split(":")[0];
    }
  }

  return host;
}

function isValidHostname(value) {
  const host = normalizeHostname(value);

  if (!host || host.length > 253) {
    return false;
  }

  if (isIP(host)) {
    return true;
  }

  if (
    host === "localhost" ||
    host === "localhost.localdomain"
  ) {
    return true;
  }

  if (host.endsWith(".")) {
    return false;
  }

  const labels = host.split(".");

  if (labels.length < 2) {
    return false;
  }

  return labels.every(label => {
    if (
      !label ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-")
    ) {
      return false;
    }

    return /^[a-zA-Z0-9-]+$/.test(label);
  });
}

function isValidSNI(value) {
  const host = normalizeHostname(value);

  return Boolean(
    host &&
    !isIP(host) &&
    isValidHostname(host)
  );
}

function normalizeSNI(value, fallback = "cloudflare.com") {
  const host = normalizeHostname(value);

  if (isValidSNI(host)) {
    return host;
  }

  const fallbackHost = normalizeHostname(fallback);

  if (isValidSNI(fallbackHost)) {
    return fallbackHost;
  }

  return "cloudflare.com";
}

function normalizeCleanIP(value) {
  if (!value || typeof value !== "string") {
    return [];
  }

  return [...new Set(
    value
      .split(/[,;\s]+/)
      .map(v => v.trim())
      .filter(Boolean)
      .filter(v => isIP(v))
  )];
}

function getCleanIPFromValue(settings, params, paramKeys = ["cleanip"]) {
  const value = getPriorityValue(
    settings,
    params,
    "cleanip",
    ...paramKeys
  );

  return normalizeCleanIP(value);
}

function resolveServer(server, cleanIPs = []) {
  const cleanIP = cleanIPs.find(v => isIP(v));

  if (cleanIP) {
    return cleanIP;
  }

  const normalized = normalizeHostname(server);

  return isValidHostname(normalized)
    ? normalized
    : null;
}

function normalizePort(value, fallback) {
  const port = Number(value);

  if (
    Number.isInteger(port) &&
    port >= 1 &&
    port <= 65535
  ) {
    return port;
  }

  if (
    Number.isInteger(fallback) &&
    fallback >= 1 &&
    fallback <= 65535
  ) {
    return fallback;
  }

  return null;
}

function isValidRealityPublicKey(value) {
  if (typeof value !== "string") {
    return false;
  }

  const key = value.trim();

  if (!/^[A-Za-z0-9_-]+$/.test(key) || key.length !== 43) {
    return false;
  }

  try {
    let base64 = key
      .replace(/-/g, "+")
      .replace(/_/g, "/");

    while (base64.length % 4 !== 0) {
      base64 += "=";
    }

    return atob(base64).length === 32;
  } catch {
    return false;
  }
}

function isValidRealityShortId(value) {
  if (typeof value !== "string") {
    return true;
  }

  const shortId = value.trim();

  if (!shortId) {
    return true;
  }

  return (
    /^[0-9a-fA-F]+$/.test(shortId) &&
    shortId.length <= 16 &&
    shortId.length % 2 === 0
  );
}

function normalizeFingerprint(value) {
  const allowed = new Set([
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android"
  ]);

  const fingerprint = String(value || "")
    .trim()
    .toLowerCase();

  return allowed.has(fingerprint)
    ? fingerprint
    : "chrome";
}

function normalizePath(value) {
  if (typeof value !== "string" || !value.trim()) {
    return "/";
  }

  let path = value.trim();

  path = path
    .replace(/^https?:\/\//i, "")
    .replace(/^wss?:\/\//i, "");

  if (
    !path.startsWith("/") &&
    !path.startsWith("?")
  ) {
    path = `/${path}`;
  }

  path = path.split("#")[0];

  if (!path || path === "/") {
    return "/";
  }

  if (
    path.length > 4096 ||
    /[\u0000-\u001F\u007F]/.test(path)
  ) {
    return null;
  }

  return path;
}

function normalizeIPVersion(value) {
  const raw = String(value || "")
    .trim()
    .toLowerCase();

  if (!raw || raw === "none" || raw === "auto") {
    return undefined;
  }

  const mapping = {
    ipv4: "ipv4_only",
    ipv6: "ipv6_only",
    ipv4_only: "ipv4_only",
    ipv6_only: "ipv6_only",
    prefer_ipv4: "prefer_ipv4",
    prefer_ipv6: "prefer_ipv6"
  };

  return mapping[raw];
}

function applyTLS(config, options = {}) {
  const {
    enabled = true,
    sni,
    fingerprint,
    alpn,
    reality
  } = options;

  if (!enabled) {
    config.tls = {
      enabled: false
    };
    return;
  }

  config.tls = {
    enabled: true,
    server_name: normalizeSNI(sni),
    insecure: false,
    utls: {
      enabled: true,
      fingerprint: normalizeFingerprint(fingerprint)
    }
  };

  const alpnList = normalizeAlpn(alpn);

  if (alpnList.length > 0) {
    config.tls.alpn = alpnList;
  }

  if (reality) {
    config.tls.reality = reality;
  }
}

function getURLParams(urlStr) {
  try {
    return new URL(urlStr).searchParams;
  } catch {
    return null;
  }
}

function getTransportHost(hostValue, sniValue, fallback) {
  const host = normalizeHostname(
    hostValue || sniValue || fallback
  );

  return isValidHostname(host)
    ? host
    : null;
}

function applyWS(config, path, host, earlyData, earlyDataHeader) {
  const normalizedPath = normalizePath(path);

  if (normalizedPath === null) {
    return false;
  }

  const normalizedHost = normalizeHostname(host);

  if (!isValidHostname(normalizedHost)) {
    return false;
  }

  config.transport = {
    type: "ws",
    path: normalizedPath,
    headers: {
      Host: normalizedHost
    }
  };

  if (earlyData !== undefined && earlyData !== null && earlyData !== "") {
    const value = Number(earlyData);

    if (
      !Number.isInteger(value) ||
      value < 0 ||
      value > 65535
    ) {
      return false;
    }

    config.transport.max_early_data = value;
    config.transport.early_data_header_name =
      earlyDataHeader || "Sec-WebSocket-Protocol";
  }

  return true;
}

function applyHTTP(config, host, path) {
  const normalizedHost = normalizeHostname(host);
  const normalizedPath = normalizePath(path);

  if (
    !isValidHostname(normalizedHost) ||
    normalizedPath === null
  ) {
    return false;
  }

  config.transport = {
    type: "http",
    host: [normalizedHost],
    path: normalizedPath
  };

  return true;
}

function applyGRPC(config, serviceName) {
  const name = String(serviceName || "GunService").trim();

  if (!name || name.length > 256) {
    return false;
  }

  config.transport = {
    type: "grpc",
    service_name: name
  };

  return true;
}

function processConfigsWithSettings(configs, settings, limit = "all", lineage = new Map()) {
  const processedLineage = new Map();

  const processedConfigs = configs.map(c => {
    const metadata = lineage.get(String(c));

    let modifiedConfig = c;
    const parsed = parseConfig(c);
    if (!parsed || !parsed.valid) return modifiedConfig;

    if (parsed.protocol === "vless" || parsed.protocol === "trojan" || parsed.protocol === "hysteria2" || parsed.protocol === "ss") {
      modifiedConfig = applyCustomSettings(modifiedConfig, settings);

      if (settings.fragment && settings.fragment.enabled) {
        modifiedConfig = applyFragmentSettings(modifiedConfig, settings.fragment);
      }
    } else if (parsed.protocol === "vmess") {
      modifiedConfig = applyCustomSettings(modifiedConfig, settings);

      if (settings.fragment && settings.fragment.enabled) {
        modifiedConfig = applyFragmentSettings(modifiedConfig, settings.fragment);
      }
    }

    if (metadata) {
      processedLineage.set(String(modifiedConfig), metadata);
    }

    return modifiedConfig;
  });

  return {
    configs: processedConfigs,
    lineage: processedLineage
  };
}

function vlessToSingBox(urlStr, index, settings = {}) {
  try {
    const parsed = parseConfig(urlStr);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "vless"
    ) {
      return null;
    }

    const url = new URL(urlStr);
    const params = url.searchParams;

    const getParam = (...keys) =>
      getParamValue(params, ...keys);

    const getValue = (settingKey, ...keys) =>
      getPriorityValue(settings, params, settingKey, ...keys);

    const name = `${parsed.fragment || "VLESS"} #${index + 1}`;

    const uuid = parsed.uuid?.value || parsed.user || getParam("uuid");

    if (!isValidUUID(uuid)) {
      return null;
    }

    const port = normalizePort(parsed.port, null);

    if (!port) {
      return null;
    }

    const domainValue =
      getValue("domain", "domain") ||
      getParam("host");

    const hostValue =
      getValue("domain", "host") ||
      domainValue ||
      parsed.transport?.host ||
      "";

    const cleanIPs = getCleanIPFromValue(
      settings,
      params,
      ["cleanip"]
    );

    const server = resolveServer(parsed.server, cleanIPs);

    if (!server) {
      return null;
    }

    const sniValue =
      getValue("sni", "sni") ||
      parsed.security?.sni ||
      hostValue ||
      parsed.transport?.host ||
      parsed.server;

    const tlsSetting = getValue("tls", "security", "tls");
    const realityEnabled =
      Boolean(parsed.security?.reality) ||
      getParam("security")?.toLowerCase() === "reality";

    const tlsEnabled =
      realityEnabled ||
      (
        tlsSetting !== "disabled" &&
        tlsSetting !== "false" &&
        (
          tlsSetting === "tls" ||
          Boolean(parsed.security?.tls)
        )
      );

    const fingerprint =
      getValue("fingerprint", "fp", "fingerprint") ||
      parsed.security?.fingerprint ||
      "chrome";

    const alpn =
      getValue("alpn", "alpn") ||
      parsed.security?.alpn;

    const network =
      getValue("network", "type") ||
      parsed.transport?.type ||
      "tcp";

    const config = {
      type: "vless",
      tag: name,
      server,
      server_port: port,
      uuid: uuid.trim().toLowerCase()
    };

    if (parsed.security?.flow) {
      config.flow = parsed.security.flow;
    }

    if (tlsEnabled) {
      let reality;

      if (realityEnabled) {
        const publicKey =
          parsed.security?.publicKey ||
          getParam("pbk", "public-key", "publicKey");

        const shortId =
          parsed.security?.shortId ||
          getParam("sid", "short-id", "shortId");

        if (!isValidRealityPublicKey(publicKey)) {
          return null;
        }

        if (
          shortId &&
          !isValidRealityShortId(shortId)
        ) {
          return null;
        }

        reality = {
          enabled: true,
          public_key: publicKey.trim()
        };

        if (shortId) {
          reality.short_id = shortId.toLowerCase();
        }
      }

      let finalSni = normalizeSNI(
        sniValue,
        domainValue || hostValue || parsed.server
      );

      if (!sniValue || isIP(normalizeHostname(sniValue))) {
        finalSni = normalizeSNI(
          domainValue || hostValue || parsed.transport?.host || parsed.server
        );
      }

      applyTLS(config, {
        enabled: true,
        sni: finalSni,
        fingerprint,
        alpn,
        reality
      });
    }

    const udp = getValue("udp", "udp");

    if (udp !== "disabled" && udp !== "false") {
      config.packet_encoding = "xudp";
    }

    const normalizedNetwork = String(network)
      .trim()
      .toLowerCase();

    if (normalizedNetwork === "ws") {
      const path =
        parsed.transport?.path ||
        getParam("path") ||
        "/";

      const host = getTransportHost(
        hostValue,
        sniValue,
        server
      );

      const earlyData = getParam("ed", "max-early-data");
      const earlyDataHeader = getParam(
        "eh",
        "early-data-header-name"
      );

      if (
        !host ||
        !applyWS(
          config,
          path,
          host,
          earlyData,
          earlyDataHeader
        )
      ) {
        return null;
      }
    } else if (normalizedNetwork === "grpc") {
      const serviceName =
        parsed.transport?.serviceName ||
        getParam("serviceName", "service-name") ||
        "GunService";

      if (!applyGRPC(config, serviceName)) {
        return null;
      }
    } else if (normalizedNetwork === "http") {
      const host = getTransportHost(
        hostValue,
        sniValue,
        server
      );

      const path =
        parsed.transport?.path ||
        getParam("path") ||
        "/";

      if (!host || !applyHTTP(config, host, path)) {
        return null;
      }
    } else if (normalizedNetwork === "xhttp") {
      return null;
    }

    return config;
  } catch (e) {
    return null;
  }
}

function ssToSingBox(ssUrl, index, settings = {}) {
  try {
    const parsed = parseConfig(ssUrl);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "ss"
    ) {
      return null;
    }

    const method = String(
      parsed.authentication?.method || ""
    ).toLowerCase();

    const password = parsed.authentication?.password;

    if (!method || !password) {
      return null;
    }

    const allowedMethods = new Set([
      "aes-128-gcm",
      "aes-256-gcm",
      "chacha20-ietf-poly1305",
      "chacha20-poly1305",
      "aes-128-cfb",
      "aes-256-cfb",
      "chacha20",
      "chacha20-ietf",
      "2022-blake3-aes-128-gcm",
      "2022-blake3-aes-256-gcm"
    ]);

    if (!allowedMethods.has(method)) {
      return null;
    }

    const params = getURLParams(ssUrl);

    const cleanIPs = getCleanIPFromValue(
      settings,
      params
    );

    const server = resolveServer(
      parsed.server,
      cleanIPs
    );

    const port = normalizePort(parsed.port, null);

    if (!server || !port) {
      return null;
    }

    return {
      type: "shadowsocks",
      tag: `${parsed.fragment || "Shadowsocks"} #${index + 1}`,
      server,
      server_port: port,
      method,
      password: String(password)
    };
  } catch (e) {
    return null;
  }
}

function hysteria2ToSingBox(urlStr, index, settings = {}) {
  try {
    const parsed = parseConfig(urlStr);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "hysteria2"
    ) {
      return null;
    }

    const url = new URL(urlStr);
    const params = url.searchParams;

    const getParam = (...keys) =>
      getParamValue(params, ...keys);

    const getValue = (settingKey, ...keys) =>
      getPriorityValue(settings, params, settingKey, ...keys);

    const cleanIPs = getCleanIPFromValue(
      settings,
      params
    );

    const server = resolveServer(
      parsed.server,
      cleanIPs
    );

    const port = normalizePort(parsed.port, null);

    const password = parsed.user || "";

    if (!server || !port || !password) {
      return null;
    }

    const domainValue =
      getValue("domain", "domain");

    const hostValue =
      getValue("domain", "host") ||
      domainValue ||
      parsed.server;

    const sni =
      getValue("sni", "sni") ||
      parsed.security?.sni ||
      hostValue ||
      parsed.server;

    const fingerprint =
      getValue("fingerprint", "fingerprint") ||
      parsed.security?.fingerprint ||
      "chrome";

    const alpn =
      getValue("alpn", "alpn") ||
      parsed.security?.alpn;

    const config = {
      type: "hysteria2",
      tag: `${parsed.fragment || "Hysteria2"} #${index + 1}`,
      server,
      server_port: port,
      password
    };

    applyTLS(config, {
      enabled: true,
      sni,
      fingerprint,
      alpn
    });

    const obfsType =
      parsed.options?.obfs ||
      getParam("obfs");

    const obfsPassword =
      parsed.options?.obfsPassword ||
      getParam("obfs-password", "obfsPassword");

    if (obfsType && obfsPassword) {
      if (obfsType === "salamander") {
        config.obfs = {
          type: obfsType,
          password: obfsPassword
        };
      }
    }

    const up = getParam("up");
    const down = getParam("down");

    if (up || down) {
      config.up = up || "100 Mbps";
      config.down = down || "100 Mbps";
    }

    const ports = getParam("ports");

    if (ports) {
      config.ports = ports;
    }

    return config;
  } catch (e) {
    return null;
  }
}

function vmessToSingBox(vmessUrl, index, settings = {}) {
  try {
    const data = decodeVmessBase64(vmessUrl);

    if (!data || typeof data !== "object") {
      return null;
    }

    const params = data;

    const getValue = (settingKey, ...keys) =>
      getPriorityValue(settings, params, settingKey, ...keys);

    const uuid = data.id;

    if (!isValidUUID(uuid)) {
      return null;
    }

    const port = normalizePort(data.port, null);

    if (!port) {
      return null;
    }

    const cleanIPValue =
      getValue("cleanip", "add") ||
      data.add;

    const cleanIPs = normalizeCleanIP(cleanIPValue);

    const server = resolveServer(
      data.add,
      cleanIPs
    );

    if (!server) {
      return null;
    }

    const domainValue =
      getValue("domain", "host") ||
      data.host;

    const hostValue =
      getValue("domain", "host") ||
      domainValue ||
      data.host ||
      "";

    const sniValue =
      getValue("sni", "sni") ||
      data.sni ||
      hostValue ||
      data.add;

    const fingerprint =
      getValue("fingerprint", "fp") ||
      data.fp ||
      "chrome";

    const alpn =
      getValue("alpn", "alpn") ||
      data.alpn;

    const network =
      getValue("network", "net") ||
      data.net ||
      "tcp";

    const tlsSetting =
      getValue("tls", "tls");

    const tlsEnabled =
      tlsSetting === "tls" ||
      (
        tlsSetting !== "disabled" &&
        tlsSetting !== "false" &&
        String(data.tls || "").toLowerCase() === "tls"
      );

    const vmessSecurityAllowed = new Set([
      "auto",
      "aes-128-gcm",
      "chacha20-poly1305",
      "none",
      "zero"
    ]);

    const vmessSecurityRaw =
      data.scy
        ? String(data.scy).trim().toLowerCase()
        : "auto";

    const vmessSecurity =
      vmessSecurityAllowed.has(vmessSecurityRaw)
        ? vmessSecurityRaw
        : "auto";

    const config = {
      type: "vmess",
      tag: `${data.ps || "VMess"} #${index + 1}`,
      server,
      server_port: port,
      uuid: uuid.trim().toLowerCase(),
      security: vmessSecurity,
      alter_id: Number.isInteger(Number(data.aid))
        ? Number(data.aid)
        : 0
    };

    if (tlsEnabled) {
      applyTLS(config, {
        enabled: true,
        sni: sniValue,
        fingerprint,
        alpn
      });
    } else {
      applyTLS(config, {
        enabled: false
      });
    }

    const normalizedNetwork = String(network)
      .trim()
      .toLowerCase();

    if (normalizedNetwork === "ws") {
      const host = getTransportHost(
        hostValue,
        sniValue,
        server
      );

      if (
        !host ||
        !applyWS(
          config,
          data.path || "/",
          host
        )
      ) {
        return null;
      }
    } else if (normalizedNetwork === "h2" || normalizedNetwork === "http") {
      const host = getTransportHost(
        hostValue,
        sniValue,
        server
      );

      if (
        !host ||
        !applyHTTP(
          config,
          host,
          data.path || "/"
        )
      ) {
        return null;
      }
    } else if (normalizedNetwork === "grpc") {
      if (!applyGRPC(config, data.path || "GunService")) {
        return null;
      }
    }

    return config;
  } catch (e) {
    return null;
  }
}

function trojanToSingBox(trojanUrl, index, settings = {}) {
  try {
    const parsed = parseConfig(trojanUrl);

    if (
      !parsed ||
      !parsed.valid ||
      parsed.protocol !== "trojan"
    ) {
      return null;
    }

    const url = new URL(trojanUrl);
    const params = url.searchParams;

    const getParam = (...keys) =>
      getParamValue(params, ...keys);

    const getValue = (settingKey, ...keys) =>
      getPriorityValue(settings, params, settingKey, ...keys);

    const password = parsed.user;

    if (!password) {
      return null;
    }

    const port = normalizePort(parsed.port, null);

    if (!port) {
      return null;
    }

    const cleanIPs = getCleanIPFromValue(
      settings,
      params
    );

    const server = resolveServer(
      parsed.server,
      cleanIPs
    );

    if (!server) {
      return null;
    }

    const domainValue =
      getValue("domain", "domain");

    const hostValue =
      getValue("domain", "host") ||
      domainValue ||
      parsed.transport?.host;

    const sniValue =
      getValue("sni", "sni") ||
      parsed.security?.sni ||
      hostValue ||
      parsed.server;

    const fingerprint =
      getValue("fingerprint", "fp") ||
      parsed.security?.fingerprint ||
      "chrome";

    const alpn =
      getValue("alpn", "alpn") ||
      parsed.security?.alpn;

    const network =
      getValue("network", "type") ||
      parsed.transport?.type ||
      "tcp";

    const config = {
      type: "trojan",
      tag: `${parsed.fragment || "Trojan"} #${index + 1}`,
      server,
      server_port: port,
      password
    };

    applyTLS(config, {
      enabled: true,
      sni: sniValue,
      fingerprint,
      alpn
    });

    const normalizedNetwork = String(network)
      .trim()
      .toLowerCase();

    if (normalizedNetwork === "ws") {
      const host = getTransportHost(
        hostValue,
        sniValue,
        server
      );

      if (
        !host ||
        !applyWS(
          config,
          parsed.transport?.path ||
          getParam("path") ||
          "/",
          host
        )
      ) {
        return null;
      }
    } else if (normalizedNetwork === "grpc") {
      const serviceName =
        parsed.transport?.serviceName ||
        getParam("serviceName", "service-name") ||
        "GunService";

      if (!applyGRPC(config, serviceName)) {
        return null;
      }
    } else if (normalizedNetwork === "http") {
      const host = getTransportHost(
        hostValue,
        sniValue,
        server
      );

      if (
        !host ||
        !applyHTTP(
          config,
          host,
          parsed.transport?.path ||
          getParam("path") ||
          "/"
        )
      ) {
        return null;
      }
    }

    return config;
  } catch (e) {
    return null;
  }
}

function generateSingBoxConfig(configs, settings = {}, lineage = new Map()) {
  const outbounds = [];

  for (let index = 0; index < configs.length; index++) {
    const config = configs[index];

    try {
      const parsed = parseConfig(config);

      if (!parsed?.valid) continue;

      let singboxConfig = null;

      switch (parsed.protocol) {
        case "vless":
          singboxConfig = vlessToSingBox(config, index, settings);
          break;
        case "ss":
          singboxConfig = ssToSingBox(config, index, settings);
          break;
        case "hysteria2":
          singboxConfig = hysteria2ToSingBox(config, index, settings);
          break;
        case "vmess":
          singboxConfig = vmessToSingBox(config, index, settings);
          break;
        case "trojan":
          singboxConfig = trojanToSingBox(config, index, settings);
          break;
        default:
          continue;
      }

      if (!singboxConfig) continue;

      const metadata = lineage instanceof Map
        ? lineage.get(String(config))
        : undefined;

      if (metadata && typeof metadata === "object") {
        const shortMap = {
          telegram: "TG",
          github: "GH",
          mixed: "MX"
        };

        const source = shortMap[metadata.source] ||
          metadata.source ||
          "UNK";

        singboxConfig.tag = `[${source}] ${singboxConfig.tag}`;
      }

      outbounds.push(singboxConfig);
    } catch (e) {
      continue;
    }
  }

  if (outbounds.length === 0) {
    return {
      log: {
        level: "info",
        timestamp: true
      },
      inbounds: [],
      outbounds: [
        {
          type: "direct",
          tag: "direct"
        }
      ],
      route: {
        final: "direct",
        rules: []
      }
    };
  }

  const validTags = outbounds
    .map(outbound => outbound.tag)
    .filter(Boolean);

  const proxyGroups = [
    {
      type: "selector",
      tag: "select",
      outbounds: ["auto", "direct", ...validTags],
      default: "auto"
    },
    {
      type: "urltest",
      tag: "auto",
      outbounds: [...validTags],
      url: "http://www.gstatic.com/generate_204",
      interval: "2m",
      tolerance: 30,
      idle_timeout: "20m",
      interrupt_exist_connections: true
    }
  ];

  function parseDnsToken(token, defaultTag = null, detour) {
    token = String(token || "").trim();

    if (!token) return null;

    if (token === "local" || token === "local-dns") {
      return {
        type: "local",
        tag: defaultTag,
        ...(detour ? { detour } : {})
      };
    }

    if (token === "fakeip") {
      return {
        type: "fakeip",
        tag: defaultTag,
        inet4_range: "198.18.0.0/15",
        inet6_range: "fc00::/18",
        ...(detour ? { detour } : {})
      };
    }

    if (token.startsWith("dhcp://")) {
      const iface = token.slice(7).trim();

      return {
        type: "dhcp",
        tag: defaultTag,
        ...(iface && iface !== "auto"
          ? { interface: iface }
          : {}),
        ...(detour ? { detour } : {})
      };
    }

    const protocolMatch = token.match(
      /^([a-z0-9+.-]+):\/\/(.+)$/i
    );

    if (protocolMatch) {
      const protocol = protocolMatch[1].toLowerCase();
      const rest = token.substring(
        protocolMatch[0].indexOf("://") + 3
      );
      const serverPart = rest.split("/")[0].trim();

      let server = serverPart;
      let serverPort = null;

      const ipv6Match = serverPart.match(
        /^\[([^\]]+)\](?::(\d+))?$/
      );

      if (ipv6Match) {
        server = ipv6Match[1];
        serverPort = ipv6Match[2]
          ? Number(ipv6Match[2])
          : null;
      } else {
        const colonCount = (serverPart.match(/:/g) || []).length;

        if (colonCount === 1) {
          const parts = serverPart.split(":");
          server = parts[0];
          serverPort = parts[1] ? Number(parts[1]) : null;
        }
      }

      if (["udp", "tcp", "tls", "quic", "h3", "https"].includes(protocol)) {
        const result = {
          type: protocol,
          server,
          tag: defaultTag,
          ...(detour ? { detour } : {})
        };

        if (
          Number.isInteger(serverPort) &&
          serverPort > 0 &&
          serverPort <= 65535
        ) {
          result.server_port = serverPort;
        }

        return result;
      }

      if (protocol === "http3") {
        return {
          type: "h3",
          server,
          tag: defaultTag,
          ...(detour ? { detour } : {})
        };
      }

      return {
        type: "udp",
        server: token,
        tag: defaultTag,
        ...(detour ? { detour } : {})
      };
    }

    return {
      type: "udp",
      server: token,
      tag: defaultTag,
      ...(detour ? { detour } : {})
    };
  }

  function parseDnsServers(input, prefix) {
    if (!input || input === "none") return [];

    const list = Array.isArray(input)
      ? input
      : String(input).split(",");

    return list
      .map((item, index) => {
        const token = String(item || "").trim();

        if (!token) return null;

        const tag = `${prefix}${index === 0 ? "" : `-${index + 1}`}`;

        return parseDnsToken(token, tag);
      })
      .filter(Boolean);
  }

  const directServers = parseDnsServers(
    settings.direct && settings.direct !== "none"
      ? settings.direct
      : "8.8.8.8",
    "direct-dns"
  );

  const proxyServers = parseDnsServers(
    settings.dns && settings.dns !== "none"
      ? settings.dns
      : "1.1.1.1",
    "proxy-dns"
  );

  if (directServers.length === 0) {
    directServers.push({
      type: "udp",
      tag: "direct-dns",
      server: "8.8.8.8"
    });
  }

  if (proxyServers.length === 0) {
    proxyServers.push({
      type: "udp",
      tag: "proxy-dns",
      server: "1.1.1.1"
    });
  }

  const dnsStrategy = settings.ipver === "ipv6"
    ? "prefer_ipv6"
    : "prefer_ipv4";

  const dnsServers = [
    ...directServers,
    ...proxyServers.map(server => ({
      ...server,
      detour: "select"
    })),
    {
      type: "local",
      tag: "local-dns",
      detour: "direct"
    }
  ];

  for (const server of dnsServers) {
    if (
      ["https", "tls", "h3", "quic"].includes(server.type) &&
      !server.domain_resolver
    ) {
      server.domain_resolver = "local-dns";
    }
  }

  const tunAddress = [
    settings.tun_inet4 || "172.19.0.1/30"
  ];

  if (settings.ipver !== "ipv4") {
    tunAddress.push(
      settings.tun_inet6 || "fdfe:dcba:9876::1/126"
    );
  }

  const singboxConfig = {
    log: {
      level: "info",
      timestamp: true
    },

    http_clients: [
      {
        tag: "rule-set-client",
        detour: "direct"
      }
    ],

    dns: {
      servers: dnsServers,
      rules: [
        {
          clash_mode: "Global",
          action: "route",
          server: "proxy-dns"
        },
        {
          clash_mode: "Direct",
          action: "route",
          server: "direct-dns"
        },
        {
          domain_suffix: ".ir",
          action: "route",
          server: "direct-dns"
        }
      ],
      final: "direct-dns",
      strategy: dnsStrategy
    },

    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        interface_name: "singbox-tun",
        mtu: 1500,
        address: tunAddress,
        auto_route: true,
        strict_route: true,
        sniff: false
      }
    ],

    outbounds: [
      ...outbounds,
      {
        type: "direct",
        tag: "direct"
      },
      {
        type: "block",
        tag: "block"
      },
      ...proxyGroups
    ],

    route: {
      auto_detect_interface: true,

      default_domain_resolver: "direct-dns",
      default_http_client: "rule-set-client",

      rules: [
        {
          protocol: "dns",
          outbound: "direct"
        },
        {
          clash_mode: "Direct",
          outbound: "direct"
        },
        {
          clash_mode: "Global",
          outbound: "select"
        },
        {
          rule_set: [
            "geoip-private",
            "geosite-private",
            "geosite-ir",
            "geoip-ir"
          ],
          outbound: "direct"
        },
        {
          rule_set: "geosite-ads",
          action: "reject"
        }
      ],

      rule_set: [
        {
          type: "remote",
          tag: "geosite-ads",
          format: "binary",
          url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/category-ads-all.srs"
        },
        {
          type: "remote",
          tag: "geosite-private",
          format: "binary",
          url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/private.srs"
        },
        {
          type: "remote",
          tag: "geosite-ir",
          format: "binary",
          url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/category-ir.srs"
        },
        {
          type: "remote",
          tag: "geoip-private",
          format: "binary",
          url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/private.srs"
        },
        {
          type: "remote",
          tag: "geoip-ir",
          format: "binary",
          url: "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/ir.srs"
        }
      ],

      final: "select"
    }
  };

  return singboxConfig;
}

function processConfigsWithSettingsWrapper(configs, settings, limit = "all", lineage = new Map()) {
  return processConfigsWithSettings(configs, settings, limit, lineage);
}

function getProtocolFromConfig(config) {
  const value = String(config).trim().toLowerCase();

  if (value.startsWith("vless://")) {
    return "vless";
  } else if (value.startsWith("ss://") || value.startsWith("shadowsocks://")) {
    return "ss";
  } else if (value.startsWith("hysteria2://") || value.startsWith("hy2://")) {
    return "hysteria2";
  } else if (value.startsWith("vmess://")) {
    return "vmess";
  } else if (value.startsWith("trojan://")) {
    return "trojan";
  }

  return null;
}

function applyLimitBalanced(configs, limit, protocolSettings, sourceFilter, settings) {
  if (limit === "all") {
    return configs;
  }

  const limitNum = parseInt(limit, 10);

  if (isNaN(limitNum) || limitNum <= 0) {
    return configs;
  }

  const selectedProtocols = getSelectedProtocols(protocolSettings);
  const mixerOrOptimizerActive =
    settings.smartMixerEnabled || settings.optimizerEnabled;

  const protocolBuckets = {};

  for (const protocol of selectedProtocols) {
    protocolBuckets[protocol] = [];
  }

  for (const config of configs) {
    const protocol = getProtocolFromConfig(config);

    if (!protocol || !selectedProtocols.includes(protocol)) {
      continue;
    }

    protocolBuckets[protocol].push(config);
  }

  const availableProtocols = selectedProtocols.filter(
    protocol => protocolBuckets[protocol]?.length
  );

  if (!availableProtocols.length) {
    return [];
  }

  if (mixerOrOptimizerActive) {
    const perProtocol = Math.floor(
      limitNum / availableProtocols.length
    );

    let remainder =
      limitNum % availableProtocols.length;

    const picked = [];
    const selectedSet = new Set();

    for (const protocol of shuffleArray(availableProtocols)) {
      const target =
        perProtocol + (remainder-- > 0 ? 1 : 0);

      const bucket = shuffleArray(
        protocolBuckets[protocol]
      );

      let added = 0;

      for (const config of bucket) {
        if (picked.length >= limitNum) {
          break;
        }

        if (added >= target) {
          break;
        }

        const key = String(config);

        if (selectedSet.has(key)) {
          continue;
        }

        selectedSet.add(key);
        picked.push(config);
        added++;
      }
    }

    if (picked.length < limitNum) {
      const fallbackCandidates = shuffleArray(
        configs.filter(config => {
          const protocol = getProtocolFromConfig(config);

          return (
            protocol &&
            selectedProtocols.includes(protocol) &&
            !selectedSet.has(String(config))
          );
        })
      );

      for (const config of fallbackCandidates) {
        if (picked.length >= limitNum) {
          break;
        }

        picked.push(config);
        selectedSet.add(String(config));
      }
    }

    return shuffleArray(picked).slice(0, limitNum);
  }

  const sourceNames =
    sourceFilter === "telegram" || sourceFilter === "github"
      ? [sourceFilter]
      : ["telegram", "github"];

  const sourceProtocolBuckets = {};

  for (const source of sourceNames) {
    sourceProtocolBuckets[source] = {};

    for (const protocol of selectedProtocols) {
      sourceProtocolBuckets[source][protocol] = [];
    }
  }

  const sourceConfigSets = {};

  for (const source of sourceNames) {
    sourceConfigSets[source] = {};

    for (const protocol of selectedProtocols) {
      sourceConfigSets[source][protocol] = new Set(
        (ALL_CONFIGS_BY_SOURCE[source]?.[protocol] || [])
          .map(config => String(config))
      );
    }
  }

  for (const config of configs) {
    const protocol = getProtocolFromConfig(config);

    if (!protocol || !selectedProtocols.includes(protocol)) {
      continue;
    }

    const key = String(config);

    const matchingSources = sourceNames.filter(
      source =>
        sourceConfigSets[source][protocol]?.has(key)
    );

    if (matchingSources.length > 0) {
      const chosenSource =
        matchingSources[
          Math.floor(
            Math.random() * matchingSources.length
          )
        ];

      sourceProtocolBuckets[chosenSource][protocol].push(config);
    } else {
      const fallbackSource =
        sourceNames[Math.floor(Math.random() * sourceNames.length)];
      sourceProtocolBuckets[fallbackSource][protocol].push(config);
    }
  }

  const sourceBalancedAvailable =
    sourceNames.some(source =>
      selectedProtocols.some(
        protocol =>
          sourceProtocolBuckets[source][protocol]?.length
      )
    );

  if (sourceNames.length > 1 && sourceBalancedAvailable) {
    const sourceProtocolAvailable = sourceNames.map(source => ({
      source,
      protocols: selectedProtocols
        .filter(
          protocol =>
            sourceProtocolBuckets[source][protocol]?.length
        )
        .map(protocol => ({
          protocol,
          configs: shuffleArray(
            sourceProtocolBuckets[source][protocol]
          ),
          count: 0,
          target: 0
        })),
      count: 0,
      target: 0
    }));

    const usableSources = sourceProtocolAvailable.filter(
      source => source.protocols.length > 0
    );

    const sourceAvailableTotal = usableSources.reduce(
      (total, source) =>
        total +
        source.protocols.reduce(
          (sum, protocol) =>
            sum + protocol.configs.length,
          0
        ),
      0
    );

    const finalLimit = Math.min(
      limitNum,
      sourceAvailableTotal
    );

    const shuffledSources = shuffleArray(usableSources);

    const sourceBase = Math.floor(
      finalLimit / shuffledSources.length
    );

    let sourceRemainder =
      finalLimit % shuffledSources.length;

    for (const source of shuffledSources) {
      source.target =
        sourceBase +
        (sourceRemainder-- > 0 ? 1 : 0);

      const sourceAvailable =
        source.protocols.reduce(
          (sum, protocol) =>
            sum + protocol.configs.length,
          0
        );

      source.count = Math.min(
        source.target,
        sourceAvailable
      );
    }

    let sourceRemaining =
      finalLimit -
      shuffledSources.reduce(
        (total, source) =>
          total + source.count,
        0
      );

    while (sourceRemaining > 0) {
      const candidates = shuffledSources.filter(
        source =>
          source.count <
          source.protocols.reduce(
            (sum, protocol) =>
              sum + protocol.configs.length,
            0
          )
      );

      if (!candidates.length) {
        break;
      }

      const minCount = Math.min(
        ...candidates.map(source => source.count)
      );

      const balancedSources = candidates.filter(
        source => source.count === minCount
      );

      const source =
        balancedSources[
          Math.floor(
            Math.random() *
            balancedSources.length
          )
        ];

      source.count++;
      sourceRemaining--;
    }

    const picked = [];

    for (const source of shuffledSources) {
      if (source.count <= 0) {
        continue;
      }

      const shuffledProtocols =
        shuffleArray(source.protocols);

      const protocolBase = Math.floor(
        source.count /
        shuffledProtocols.length
      );

      let protocolRemainder =
        source.count %
        shuffledProtocols.length;

      for (const protocol of shuffledProtocols) {
        protocol.target =
          protocolBase +
          (protocolRemainder-- > 0 ? 1 : 0);

        protocol.count = Math.min(
          protocol.target,
          protocol.configs.length
        );
      }

      let protocolRemaining =
        source.count -
        shuffledProtocols.reduce(
          (total, protocol) =>
            total + protocol.count,
          0
        );

      while (protocolRemaining > 0) {
        const candidates =
          shuffledProtocols.filter(
            protocol =>
              protocol.count <
              protocol.configs.length
          );

        if (!candidates.length) {
          break;
        }

        const minCount = Math.min(
          ...candidates.map(
            protocol => protocol.count
          )
        );

        const balancedProtocols =
          candidates.filter(
            protocol =>
              protocol.count === minCount
          );

        const protocol =
          balancedProtocols[
            Math.floor(
              Math.random() *
              balancedProtocols.length
            )
          ];

        protocol.count++;
        protocolRemaining--;
      }

      for (const protocol of shuffledProtocols) {
        if (protocol.count > 0) {
          picked.push(
            ...protocol.configs.slice(
              0,
              protocol.count
            )
          );
        }
      }
    }

    const selectedSet = new Set(
      picked.map(config => String(config))
    );

    if (picked.length < finalLimit) {
      const fallbackCandidates = shuffleArray(
        configs.filter(config => {
          const protocol = getProtocolFromConfig(config);

          return (
            protocol &&
            selectedProtocols.includes(protocol) &&
            !selectedSet.has(String(config))
          );
        })
      );

      for (const config of fallbackCandidates) {
        if (picked.length >= finalLimit) {
          break;
        }

        picked.push(config);
        selectedSet.add(String(config));
      }
    }

    return shuffleArray(picked).slice(0, finalLimit);
  }

  const perProtocol = Math.floor(
    limitNum / availableProtocols.length
  );

  let remainder =
    limitNum % availableProtocols.length;

  const picked = [];

  for (const protocol of shuffleArray(availableProtocols)) {
    const target =
      perProtocol +
      (remainder-- > 0 ? 1 : 0);

    const bucket = shuffleArray(
      protocolBuckets[protocol]
    );

    picked.push(
      ...bucket.slice(0, target)
    );
  }

  if (picked.length < limitNum) {
    const selectedSet = new Set(
      picked.map(config => String(config))
    );

    const fallbackCandidates = shuffleArray(
      configs.filter(config => {
        const protocol = getProtocolFromConfig(config);

        return (
          protocol &&
          selectedProtocols.includes(protocol) &&
          !selectedSet.has(String(config))
        );
      })
    );

    for (const config of fallbackCandidates) {
      if (picked.length >= limitNum) {
        break;
      }

      picked.push(config);
      selectedSet.add(String(config));
    }
  }

  return shuffleArray(picked).slice(0, limitNum);
}

function applyLineageTags(configs, lineageMap) {
  return configs.map(config => {
    const metadata = lineageMap.get(String(config));

    if (!metadata || !metadata.source) {
      return config;
    }

    const shortMap = {
      telegram: "TG",
      github: "GH",
      mixed: "MX"
    };

    const shortSource =
      shortMap[metadata.source] || metadata.source;

    const parsed = parseConfig(config);

    if (!parsed || !parsed.valid) {
      return config;
    }

    if (parsed.protocol === "vmess") {
      const data = decodeVmessBase64(config);

      if (!data || typeof data !== "object") {
        return config;
      }

      const existingName =
        data.ps && String(data.ps).trim()
          ? String(data.ps).trim()
          : "";

      data.ps = existingName
        ? `[${shortSource}] ${existingName}`
        : `[${shortSource}]`;

      const encoded = encodeVmessConfig(data);

      return encoded || config;
    }

    const hashIndex = config.indexOf("#");

    const baseUrl =
      hashIndex === -1
        ? config
        : config.substring(0, hashIndex);

    const existingFragment =
      hashIndex === -1
        ? ""
        : config.substring(hashIndex + 1);

    const decodedFragment = (() => {
      try {
        return decodeURIComponent(existingFragment);
      } catch {
        return existingFragment;
      }
    })();

    const newFragment = decodedFragment
      ? `[${shortSource}] ${decodedFragment}`
      : `[${shortSource}]`;

    return `${baseUrl}#${encodeURIComponent(newFragment)}`;
  });
}

export default {
  async scheduled(event, env, ctx) {
    if (event.cron === "0 */3 * * *") {
      ctx.waitUntil((async () => {
        try {
          const merged = await fetchConfigsFromDirectUrls("both");

          await env.KV.put("cached_configs_both", JSON.stringify({
            timestamp: Date.now(),
            bySource: ALL_CONFIGS_BY_SOURCE,
            merged
          }), { expirationTtl: 10800 });

          await env.KV.put("cached_configs_telegram", JSON.stringify({
            timestamp: Date.now(),
            bySource: {
              telegram: ALL_CONFIGS_BY_SOURCE.telegram,
              github: {
                vless: [], ss: [], hysteria2: [], vmess: [], trojan: []
              }
            },
            merged
          }), { expirationTtl: 10800 });

          await env.KV.put("cached_configs_github", JSON.stringify({
            timestamp: Date.now(),
            bySource: {
              telegram: {
                vless: [], ss: [], hysteria2: [], vmess: [], trojan: []
              },
              github: ALL_CONFIGS_BY_SOURCE.github
            },
            merged
          }), { expirationTtl: 10800 });
        } catch (e) {
          console.error("Cron cache failed:", e);
        }
      })());
    }
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/login" || url.pathname === "/cf" || url.pathname === "/") {
      return new Response(getHTML(), {
        headers: {
          "content-type": "text/html;charset=utf-8",
          "cache-control": "no-cache, no-store, must-revalidate"
        }
      });
    }

    if (url.pathname === "/api/settings") {
      if (request.method === "POST") {
        try {
          if (!env.KV) {
            return new Response(JSON.stringify({ error: "KV not configured" }), {
              status: 500,
              headers: { "content-type": "application/json;charset=utf-8" }
            });
          }
          const data = await request.json();
          await env.KV.put(SETTINGS_KV_KEY, JSON.stringify(data));
          return new Response(JSON.stringify({ ok: true }), {
            headers: { "content-type": "application/json;charset=utf-8" }
          });
        } catch (error) {
          return new Response(JSON.stringify({ error: "Invalid JSON" }), {
            status: 400,
            headers: { "content-type": "application/json;charset=utf-8" }
          });
        }
      } else {
        try {
          if (!env.KV) {
            return new Response("{}", { headers: { "content-type": "application/json" } });
          }
          const saved = await env.KV.get(SETTINGS_KV_KEY);
          return new Response(saved || "{}", {
            headers: {
              "content-type": "application/json",
              "cache-control": "no-cache, no-store, must-revalidate"
            }
          });
        } catch (error) {
          return new Response("{}", { headers: { "content-type": "application/json" } });
        }
      }
    }

    if (url.pathname === "/api/configs") {
      try {
        const settingsRaw = await env.KV.get(SETTINGS_KV_KEY);
        const settings = settingsRaw ? JSON.parse(settingsRaw) : {};

        const sourceFilter = settings.sourceFilter || "telegram";

        await getConfigsWithCache(env, sourceFilter);

        const limit = settings.limit || "100";
        const networkFilter = settings.filterNetwork || "all";
        const securityFilter = settings.filterSecurity || "all";
        const protocolSettings = settings.protocols || {};

        const filterEnabled = settings.filter_enabled === true;

        let allConfigs = getAllConfigsByProtocols(protocolSettings, sourceFilter);

        if (filterEnabled && (networkFilter !== "all" || securityFilter !== "all")) {
          allConfigs = filterConfigs(allConfigs, networkFilter, securityFilter);
        }

        let processedConfigs = allConfigs;
        let lineageMap = new Map();

        if (settings.smartMixerEnabled) {
          const parsedConfigs = allConfigs
            .map(config => {
              try {
                return parseConfig(config);
              } catch {
                return null;
              }
            })
            .filter(parsed => parsed?.valid)
            .map(parsed =>
              SmartConfigMixer.fromParsedConfig(parsed)
            )
            .filter(Boolean);

          const mixerResult = SmartConfigMixer.mix(
            parsedConfigs,
            {
              maxCandidates: Infinity,
              removeDuplicates: true,
              preserveOriginals: false,
              source: sourceFilter === "both" ? "mixed" : sourceFilter,
              sources: sourceFilter === "both"
                ? ["telegram", "github"]
                : [sourceFilter]
            }
          );

          processedConfigs = mixerResult.configs;

          if (mixerResult.lineage instanceof Map) {
            for (const [key, value] of mixerResult.lineage.entries()) {
              lineageMap.set(String(key), value);
            }
          }
        }

        if (settings.optimizerEnabled) {
          const optimizeResult = ConfigProcessor.optimizeConfigs(
            processedConfigs,
            settings
          );

          const previousLineage = lineageMap;
          const newLineage = new Map();

          for (const config of optimizeResult.validConfigs) {
            const metadata = previousLineage.get(String(config));

            if (metadata) {
              newLineage.set(String(config), metadata);
            }
          }

          processedConfigs = optimizeResult.validConfigs;
          lineageMap = newLineage;
        }

        let finalConfigs = applyLimitBalanced(
          processedConfigs,
          limit,
          protocolSettings,
          sourceFilter,
          settings
        );

        if (finalConfigs.length === 0) {
          return new Response("No configurations found", { status: 404 });
        }

        const processedResult = processConfigsWithSettings(
          finalConfigs,
          settings,
          limit,
          lineageMap
        );

        finalConfigs = processedResult.configs;
        lineageMap = processedResult.lineage;

        const format = url.searchParams.get("format") || "v2ray";

        const validFormats = ["v2ray", "clash", "singbox", "v2raycustom"];

        if (!validFormats.includes(format)) {
          return new Response("Invalid format", { status: 400 });
        }

        if (format === "clash") {
          const clashConfig = generateClashMetaConfig(
            finalConfigs,
            settings,
            lineageMap
          );

          return new Response(
            JSON.stringify(clashConfig, null, 2),
            {
              headers: {
                "content-type": "application/json;charset=utf-8",
                "cache-control": "private, max-age=300"
              }
            }
          );
        }

        if (format === "singbox") {
          const singboxConfig = generateSingBoxConfig(
            finalConfigs,
            settings,
            lineageMap
          );

          return new Response(
            JSON.stringify(singboxConfig, null, 2),
            {
              headers: {
                "content-type": "application/json;charset=utf-8",
                "cache-control": "private, max-age=300"
              }
            }
          );
        }

        if (format === "v2raycustom") {
          const v2rayCustomConfig =
            generateV2RayCustomConfig(
              finalConfigs,
              settings,
              lineageMap
            );

          return new Response(
            JSON.stringify(v2rayCustomConfig, null, 2),
            {
              headers: {
                "content-type": "application/json;charset=utf-8",
                "cache-control": "private, max-age=300"
              }
            }
          );
        }

        const lineageAwareConfigs = applyLineageTags(finalConfigs, lineageMap);

        return new Response(
          lineageAwareConfigs.join("\n"),
          {
            headers: {
              "content-type": "text/plain;charset=utf-8",
              "cache-control": "private, max-age=300"
            }
          }
        );
      } catch (error) {
        console.error("Error in /api/configs:", error);

        return new Response(
          "Internal Server Error",
          { status: 500 }
        );
      }
    }
    return new Response("Not Found", { status: 404 });
  }
};

function getHTML() {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>پنل ARISTA</title>
<style>
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0b1c3d; color: #fff; line-height: 1.6; }
.container { max-width: 800px; margin: 0 auto; padding: 20px; }
.header { background: linear-gradient(135deg, #1a3b7c 0%, #2c5282 100%); color: white; padding: 25px; border-radius: 15px; margin-bottom: 25px; text-align: center; box-shadow: 0 4px 15px rgba(0,0,0,0.2); }
h1 { margin: 0; font-size: 28px; font-weight: 700; }
.header p { margin: 10px 0 0; opacity: 0.9; }
.card { background: #13274f; padding: 25px; border-radius: 15px; margin: 15px 0; box-shadow: 0 4px 10px rgba(0,0,0,0.15); }

label { display: block; margin-top: 15px; font-weight: 600; color: #e2e8f0; }
.help-text { font-size: 13px; color: #a0aec0; margin-top: 5px; }
input, select, textarea { width: 100%; padding: 12px; margin-top: 8px; border: 1px solid #2d3748; border-radius: 8px; background: #0b1c3d; color: #fff; font-size: 14px; transition: all 0.3s ease; }
input:focus, select:focus, textarea:focus { outline: none; border-color: #4299e1; box-shadow: 0 0 0 3px rgba(66, 153, 225, 0.2); }
button { margin-top: 20px; padding: 14px; width: 100%; border: none; border-radius: 8px; color: #fff; font-weight: 600; cursor: pointer; transition: all 0.3s ease; font-size: 16px; }
button:hover { transform: translateY(-2px); box-shadow: 0 4px 12px rgba(0,0,0,0.2); }
.btn-save { background: linear-gradient(135deg, #22c55e 0%, #16a34a 100%); }
.btn-reset { background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%); }
.btn-copy { background: linear-gradient(135deg, #8b5cf6 0%, #7c3aed 100%); }
.section { background: #1e3a8a; padding: 15px; border-radius: 10px; margin-top: 15px; }
.toggle { display: flex; align-items: center; margin-bottom: 15px; }
.toggle label { margin: 0 0 0 15px; font-weight: 600; }
.switch { position: relative; display: inline-block; width: 60px; height: 30px; }
.switch input { opacity: 0; width: 0; height: 0; }
.slider { position: absolute; cursor: pointer; top: 0; left: 0; right: 0; bottom: 0; background-color: #4a5568; transition: .4s; border-radius: 34px; }
.slider:before { position: absolute; content: ""; height: 22px; width: 22px; left: 4px; bottom: 4px; background-color: white; transition: .4s; border-radius: 50%; }
input:checked + .slider { background-color: #2196F3; }
input:checked + .slider:before { transform: translateX(30px); }
.limit-section {
    background: rgba(220, 38, 38, 0.1);
    padding: 20px;
    border-radius: 12px;
    margin: 20px auto;
    border: 2px solid #ef4444;
    animation: blink-border 2s infinite;
    position: relative;
    max-width: 400px;
    text-align: center;
    width: 100%;
}
@keyframes blink-border {
    0%, 100% { border-color: #ef4444; box-shadow: 0 0 10px rgba(239, 68, 68, 0.3); }
    50% { border-color: #fca5a5; box-shadow: 0 0 15px rgba(239, 68, 68, 0.5); }
}
.limit-section::before {
    content: "⚠️ تنظیم مهم";
    position: absolute;
    top: -12px;
    right: 50%;
    transform: translateX(50%);
    background: linear-gradient(135deg, #ef4444 0%, #dc2626 100%);
    color: white;
    padding: 6px 16px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 700;
    animation: blink-text 2s infinite;
    white-space: nowrap;
    box-shadow: 0 2px 8px rgba(239, 68, 68, 0.3);
}
@keyframes blink-text {
    0%, 100% { opacity: 1; transform: translateX(50%) scale(1); }
    50% { opacity: 0.8; transform: translateX(50%) scale(1.02); }
}

.limit-section .grid {
    display: flex;
    justify-content: center;
    gap: 15px;
}

.limit-section .grid > div {
    flex: 1;
    max-width: 300px;
}

.limit-section select {
    background: rgba(11, 28, 61, 0.8);
    border: 1px solid #ef4444;
    color: white;
    text-align: center;
    font-weight: 600;
}

.limit-section .help-text {
    color: #fecaca;
    font-size: 12px;
    margin-top: 8px;
}
.protocol-checkbox {
    background: #1e3a8a;
    padding: 15px;
    border-radius: 10px;
    margin: 15px 0;
}
.protocol-checkbox-grid {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 10px;
    margin-top: 10px;
}
.protocol-checkbox-item {
    display: flex;
    align-items: center;
    padding: 10px;
    background: #13274f;
    border-radius: 8px;
    cursor: pointer;
    transition: all 0.3s ease;
}
.protocol-checkbox-item:hover {
    background: #1e3a8a;
}
.protocol-checkbox-item input {
    width: auto;
    margin: 0 10px 0 0;
}
.protocol-checkbox-item label {
    margin: 0;
    cursor: pointer;
    flex: 1;
}
textarea { height: 120px; resize: vertical; }
footer { text-align: center; margin-top: 30px; opacity: 0.7; font-size: 14px; }
.alert { position: fixed; top: 20px; left: 20px; padding: 15px 25px; background: #22c55e; color: white; border-radius: 8px; box-shadow: 0 4px 15px rgba(0,0,0,0.2); z-index: 1000; opacity: 0; transform: translateY(-20px); transition: all 0.3s ease; }
.alert.show { opacity: 1; transform: translateY(0); }
.alert.error { background: #ef4444; }
.grid { display: grid; grid-template-columns: 1fr 1fr; gap: 15px; }
@media (max-width: 768px) {
    .grid { grid-template-columns: 1fr; }
    .container { padding: 15px; }
    .header { padding: 20px; }
    .card { padding: 20px; }
    .limit-section { padding: 15px; }
    .protocol-checkbox-grid { grid-template-columns: 1fr; }
}
.accordion { margin-bottom: 15px; }
.accordion-header {
    background: linear-gradient(135deg, #1e3a8a 0%, #2c5282 100%);
    padding: 15px;
    border-radius: 10px;
    cursor: pointer;
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-weight: 600;
    transition: all 0.3s ease;
}
.accordion-header:hover { background: linear-gradient(135deg, #2c5282 0%, #3b82f6 100%); }
.accordion-content {
    background: #13274f;
    padding: 0;
    border-radius: 0 0 10px 10px;
    max-height: 0;
    overflow: hidden;
    transition: all 0.3s ease;
}
.accordion-content.open { padding: 20px; max-height: 2000px; }
.config-mode-buttons { display: flex; gap: 10px; margin-top: 15px; }
.config-mode-btn {
    flex: 1;
    padding: 12px;
    border: 2px solid #3b82f6;
    background: transparent;
    color: #fff;
    border-radius: 8px;
    cursor: pointer;
    transition: all 0.3s ease;
    font-weight: 600;
}
.config-mode-btn.active {
    background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);
    border-color: #3b82f6;
}
.config-mode-btn:hover {
    background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);
    transform: translateY(-2px);
}
@keyframes iran-flag-border {
    0%, 100% { box-shadow: 0 4px 20px rgba(35, 159, 64, 0.3); }
    33% { box-shadow: 0 4px 20px rgba(255, 255, 255, 0.3); }
    66% { box-shadow: 0 4px 20px rgba(206, 17, 38, 0.3); }
}
.processor-section {
    background: rgba(59, 130, 246, 0.1);
    padding: 20px;
    border-radius: 10px;
    margin: 20px 0;
    border: 2px solid #3b82f6;
    position: relative;
}
.processor-section::before {
    content: "⚡ پردازش کانفیگ‌ها";
    position: absolute;
    top: -12px;
    right: 50%;
    transform: translateX(50%);
    background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);
    color: white;
    padding: 4px 16px;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 700;
    white-space: nowrap;
    box-shadow: 0 2px 8px rgba(59, 130, 246, 0.3);
}
.processor-section .toggle {
    display: flex;
    align-items: center;
    justify-content: center;
    margin: 5px 0;
}
.processor-section .toggle label {
    margin: 0 15px 0 0;
    font-weight: 600;
}
.processor-section .help-text {
    text-align: center;
    color: #93c5fd;
}
.processor-grid {
    display: flex;
    justify-content: center;
    gap: 30px;
    flex-wrap: wrap;
}
.processor-grid .toggle {
    margin: 0;
}

.dns-panel-wrapper { padding: 16px 10px 12px; }
.dns-panel-description {
    max-width: 680px;
    margin: 0 auto 22px;
    color: rgba(226, 232, 240, 0.72);
    font-size: 14px;
    line-height: 1.9;
    text-align: center;
}
.dns-panel-links {
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-width: 680px;
    margin: 0 auto;
}
.dns-panel-link {
    position: relative;
    display: flex;
    align-items: center;
    gap: 14px;
    min-height: 82px;
    padding: 15px 17px;
    color: #fff;
    text-decoration: none;
    border-radius: 16px;
    overflow: hidden;
    transition: transform 0.3s ease, border-color 0.3s ease, background 0.3s ease, box-shadow 0.3s ease;
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
}
.dns-panel-link::before {
    content: "";
    position: absolute;
    inset: 0;
    pointer-events: none;
    opacity: 0;
    transition: opacity 0.3s ease;
}
.dns-panel-link.github {
    background: linear-gradient(135deg, rgba(45, 55, 72, 0.72), rgba(26, 32, 44, 0.82));
    border: 1px solid rgba(148, 163, 184, 0.22);
}
.dns-panel-link.github::before {
    background: linear-gradient(135deg, rgba(96, 165, 250, 0.08), transparent 60%);
}
.dns-panel-link.cloudflare {
    background: linear-gradient(135deg, rgba(30, 64, 175, 0.28), rgba(15, 23, 42, 0.82));
    border: 1px solid rgba(59, 130, 246, 0.28);
}
.dns-panel-link.cloudflare::before {
    background: linear-gradient(135deg, rgba(96, 165, 250, 0.12), transparent 60%);
}
.dns-panel-link:hover { transform: translateY(-3px); }
.dns-panel-link.github:hover {
    border-color: rgba(96, 165, 250, 0.5);
    box-shadow: 0 12px 35px rgba(0, 0, 0, 0.28), 0 0 25px rgba(96, 165, 250, 0.08);
}
.dns-panel-link.cloudflare:hover {
    border-color: rgba(96, 165, 250, 0.6);
    box-shadow: 0 12px 35px rgba(0, 0, 0, 0.3), 0 0 28px rgba(59, 130, 246, 0.12);
}
.dns-panel-link:hover::before { opacity: 1; }
.dns-panel-icon {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    width: 48px;
    height: 48px;
    flex: 0 0 48px;
    border-radius: 14px;
    font-size: 23px;
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid rgba(255, 255, 255, 0.08);
}
.dns-panel-info { position: relative; z-index: 1; min-width: 0; flex: 1; }
.dns-panel-title {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 6px;
    color: #f8fafc;
    font-size: 15px;
    font-weight: 700;
}
.dns-panel-badge {
    padding: 3px 8px;
    border-radius: 20px;
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid rgba(255, 255, 255, 0.09);
    color: rgba(226, 232, 240, 0.65);
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.2px;
}
.cloudflare .dns-panel-badge {
    color: #93c5fd;
    border-color: rgba(96, 165, 250, 0.18);
    background: rgba(59, 130, 246, 0.09);
}
.dns-panel-url {
    color: rgba(203, 213, 225, 0.5);
    font-family: "SFMono-Regular", Consolas, "Liberation Mono", monospace;
    font-size: 11px;
    line-height: 1.5;
    word-break: break-all;
}
.dns-panel-arrow {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    flex: 0 0 34px;
    border-radius: 10px;
    background: rgba(255, 255, 255, 0.06);
    border: 1px solid rgba(255, 255, 255, 0.08);
    color: rgba(255, 255, 255, 0.55);
    font-size: 18px;
    transition: transform 0.3s ease, color 0.3s ease, background 0.3s ease;
}
.dns-panel-link:hover .dns-panel-arrow {
    transform: translateX(-4px);
    color: #fff;
    background: rgba(255, 255, 255, 0.1);
}
.dns-panel-tip {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    max-width: 680px;
    margin: 16px auto 0;
    padding: 12px 14px;
    border-radius: 12px;
    background: rgba(59, 130, 246, 0.055);
    border: 1px solid rgba(96, 165, 250, 0.1);
}
.dns-panel-tip span { flex: 0 0 auto; font-size: 16px; line-height: 1.5; }
.dns-panel-tip p { margin: 0; color: rgba(191, 219, 254, 0.68); font-size: 12px; line-height: 1.8; }
@media (max-width: 600px) {
    .dns-panel-wrapper { padding: 12px 6px 8px; }
    .dns-panel-description { font-size: 13px; margin-bottom: 16px; line-height: 1.8; }
    .dns-panel-link { min-height: 76px; padding: 12px; gap: 11px; border-radius: 14px; }
    .dns-panel-icon { width: 42px; height: 42px; flex-basis: 42px; border-radius: 12px; font-size: 20px; }
    .dns-panel-title { font-size: 13px; gap: 6px; }
    .dns-panel-badge { font-size: 9px; padding: 2px 6px; }
    .dns-panel-url { font-size: 9px; }
    .dns-panel-arrow { width: 30px; height: 30px; flex-basis: 30px; font-size: 16px; }
    .dns-panel-tip { padding: 10px 11px; }
    .dns-panel-tip p { font-size: 11px; }
}

</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>پنل ARISTA</h1>
<p>تولید و سفارشی‌سازی کانفیگ‌های Vless، Vmess, Trojan, Shadowsocks, Hysteria2</p>
</div>

<div style="
    background: white;
    padding: 20px;
    border-radius: 12px;
    margin: 20px auto;
    text-align: center;
    box-shadow: 0 4px 20px rgba(0,0,0,0.1);
    border: 3px solid;
    border-image: linear-gradient(180deg,
        #239F40 0%, #239F40 33.33%,
        white 33.33%, white 66.66%,
        #CE1126 66.66%, #CE1126 100%) 1;
    animation: iran-flag-border 2s infinite;
    position: relative;
    max-width: 90%;
">
    <div style="
        position: absolute;
        top: -15px;
        right: 50%;
        transform: translateX(50%);
        background: linear-gradient(180deg, #239F40, white, #CE1126);
        color: #333;
        padding: 6px 16px;
        border-radius: 8px;
        font-size: 14px;
        font-weight: 700;
        box-shadow: 0 2px 8px rgba(0,0,0,0.2);
        white-space: nowrap;
    ">
        ایران همیشه جاودان
    </div>
    <p style="
        color: #333;
        font-size: 18px;
        font-weight: 700;
        margin: 0;
        line-height: 1.5;
        text-shadow: 0 1px 2px rgba(0,0,0,0.1);
    ">
        مرگ بر جمهوری اسلامی
    </p>
</div>

<div class="card">

<div class="accordion">
    <div class="accordion-header" onclick="toggleAccordion('dnsPanel')">
        <span>🌐 دسترسی به وب‌پنل DNS</span>
        <span id="dnsPanelIcon">▼</span>
    </div>

    <div class="accordion-content" id="dnsPanelContent">
        <div class="dns-panel-wrapper">

            <p class="dns-panel-description">
                برای مشاهده، جست‌وجو و استفاده از فهرست DNSهای جمع‌آوری‌شده،
                یکی از نسخه‌های وب‌پنل را انتخاب کنید.
            </p>

            <div class="dns-panel-links">

                <a href="https://newtest2354-commits.github.io/AristaDnsHUB/"
                   target="_blank"
                   rel="noopener noreferrer"
                   class="dns-panel-link github">

                    <div class="dns-panel-icon">🌐</div>

                    <div class="dns-panel-info">
                        <div class="dns-panel-title">
                            وب‌پنل Arista DNS
                            <span class="dns-panel-badge">GitHub Pages</span>
                        </div>

                        <div class="dns-panel-url">
                            aristapanell-cell.github.io/AristaDns
                        </div>
                    </div>

                    <div class="dns-panel-arrow">→</div>

                </a>

                <a href="https://aristadns.arista-panel.workers.dev/"
                   target="_blank"
                   rel="noopener noreferrer"
                   class="dns-panel-link cloudflare">

                    <div class="dns-panel-icon">☁️</div>

                    <div class="dns-panel-info">
                        <div class="dns-panel-title">
                            وب‌پنل Arista DNS
                            <span class="dns-panel-badge">Cloudflare</span>
                        </div>

                        <div class="dns-panel-url">
                            aristadns.arista-panel.workers.dev
                        </div>
                    </div>

                    <div class="dns-panel-arrow">→</div>

                </a>

            </div>

            <div class="dns-panel-tip">
                <span>💡</span>
                <p>
                    دو نسخه از وب‌پنل برای دسترسی آسان‌تر به اطلاعات DNSهای پروژه در دسترس است.
                </p>
            </div>

        </div>
    </div>
</div>

<div class="processor-section">
    <div class="processor-grid">
        <div class="toggle">
            <label class="switch">
                <input type="checkbox" id="smartMixerEnabled">
                <span class="slider"></span>
            </label>
            <label>تبدیل زنجیره‌ای</label>
        </div>
        <div class="toggle">
            <label class="switch">
                <input type="checkbox" id="optimizerEnabled">
                <span class="slider"></span>
            </label>
            <label>بهینه‌ساز</label>
        </div>
    </div>
    <div class="help-text">ترکیب و بهینه‌سازی هوشمند کانفیگ‌ها</div>
</div>

<div class="accordion">
    <div class="accordion-header" onclick="toggleAccordion('sourceFilter')">
        <span>فیلتر کانفیگ‌ها بر اساس منبع</span>
        <span id="sourceFilterIcon">▼</span>
    </div>
    <div class="accordion-content" id="sourceFilterContent">
        <label>انتخاب منبع کانفیگ‌ها</label>
        <select id="sourceFilter">
            <option value="telegram">کانفیگ‌های تلگرام</option>
            <option value="github">کانفیگ‌های گیتهاب</option>
            <option value="both">هر دو منبع</option>
        </select>
        <div class="help-text">منبع کانفیگ‌ها را انتخاب کنید. پیشفرض: کانفیگ‌های تلگرام</div>
    </div>
</div>

<div class="section">
<div class="toggle">
<label class="switch">
<input type="checkbox" id="general_enabled" checked>
<span class="slider"></span>
</label>
<label>تنظیمات عمومی و انتخاب نوع پروتکل‌ها</label>
</div>

<div id="general_settings">

<div class="protocol-checkbox">
<label>انتخاب پروتکل‌ها</label>
<div class="protocol-checkbox-grid">
<div class="protocol-checkbox-item">
<input type="checkbox" id="protocol_vless" checked>
<label for="protocol_vless">VLESS</label>
</div>
<div class="protocol-checkbox-item">
<input type="checkbox" id="protocol_ss" checked>
<label for="protocol_ss">Shadowsocks</label>
</div>
<div class="protocol-checkbox-item">
<input type="checkbox" id="protocol_hysteria2" checked>
<label for="protocol_hysteria2">Hysteria2</label>
</div>
<div class="protocol-checkbox-item">
<input type="checkbox" id="protocol_vmess" checked>
<label for="protocol_vmess">VMess</label>
</div>
<div class="protocol-checkbox-item">
<input type="checkbox" id="protocol_trojan" checked>
<label for="protocol_trojan">Trojan</label>
</div>
</div>
<div class="help-text">پروتکل‌هایی که می‌خواهید در خروجی قرار گیرند را انتخاب کنید</div>
</div>

<div class="grid">
<div>
<label>DNS ریموت</label>
<input id="dns" placeholder="مثال: 8.8.8.8,1.1.1.1,https://dns.google/dns-query" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">سرورهای DNS یا آدرس‌های DoH را وارد کنید (جدا شده با کاما، مثال: 8.8.8.8,1.1.1.1 یا https://dns.google/dns-query)</div>
</div>
<div>
<label>DNS مستقیم</label>
<input id="direct" placeholder="مثال: 127.0.0.1,8.8.8.8" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">سرورهای DNS برای اتصالات مستقیم را وارد کنید (جدا شده با کاما، مثال: 127.0.0.1,8.8.8.8)</div>
</div>
</div>

<div class="grid">
<div>
<label>IP تمیز (Fix IP)</label>
<input id="cleanip" placeholder="مثال: 8.219.190.62,1.1.1.1" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">آدرس‌های IP تمیز خود را وارد کنید (جدا شده با کاما)</div>
</div>
<div>
<label>دامنه</label>
<input id="domain" placeholder="مثال: zula.ir,example.com" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">دامنه‌ها برای مسیریابی را وارد کنید (جدا شده با کاما، مثال: zula.ir,example.com)</div>
</div>
</div>

<div class="grid">
<div>
<label>SNI</label>
<input id="sni" placeholder="مثال: example.com,cloudflare.com" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">Server Name Indication برای TLS را وارد کنید (جدا شده با کاما، مثال: example.com,cloudflare.com)</div>
</div>
<div>
<label>ALPN</label>
<select id="alpn">
<option value="none">هیچکدام</option>
<option value="h2">HTTP/2</option>
<option value="http/1.1">HTTP/1.1</option>
<option value="h2,http/1.1">HTTP/2 + HTTP/1.1</option>
<option value="h3">HTTP/3</option>
</select>
<div class="help-text">پروتکل‌های لایه کاربردی</div>
</div>
</div>

<div class="grid">
<div>
<label>اثر انگشت</label>
<select id="fingerprint">
<option value="none">هیچکدام</option>
<option value="chrome">Chrome</option>
<option value="firefox">Firefox</option>
<option value="safari">Safari</option>
<option value="ios">iOS</option>
<option value="android">Android</option>
<option value="edge">Edge</option>
<option value="360">360</option>
<option value="qq">QQ</option>
</select>
<div class="help-text">اثر انگشت TLS کلاینت</div>
</div>
<div>
<label>نسخه IP</label>
<select id="ipver">
<option value="none">هیچکدام</option>
<option value="ipv4">IPv4</option>
<option value="ipv6">IPv6</option>
<option value="auto">خودکار</option>
</select>
</div>
</div>

<div class="grid">
<div>
<label>شبکه</label>
<select id="network">
<option value="none">هیچکدام</option>
<option value="tcp">TCP</option>
<option value="ws">WebSocket</option>
<option value="h2">HTTP/2</option>
<option value="grpc">gRPC</option>
<option value="quic">QUIC</option>
<option value="kcp">KCP</option>
<option value="http">HTTP</option>
</select>
</div>
<div>
<label>TLS</label>
<select id="tls">
<option value="none">هیچکدام</option>
<option value="enabled">فعال</option>
<option value="disabled">غیرفعال</option>
</select>
</div>
</div>

<div class="grid">
<div>
<label>UDP</label>
<select id="udp">
<option value="none">هیچکدام</option>
<option value="enabled">فعال</option>
<option value="disabled">غیرفعال</option>
</select>
</div>
</div>
</div>
</div>

<div class="section">
<div class="toggle">
<label class="switch">
<input type="checkbox" id="fragment_enabled">
<span class="slider"></span>
</label>
<label>تنظیمات فرگمنت</label>
</div>

<div id="fragment_settings">
<div class="grid">
<div>
<label>بسته‌ها</label>
<input id="frag_packets" value="2-4" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">محدوده تکه‌تکه‌سازی بسته‌ها</div>
</div>
<div>
<label>طول</label>
<input id="frag_length" value="80-150" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">محدوده طول تکه‌ها</div>
</div>
</div>

<div class="grid">
<div>
<label>فاصله</label>
<input id="frag_interval" value="20-40" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">محدوده فاصله بین تکه‌ها</div>
</div>
<div>
<label>تأخیر</label>
<input id="frag_sleep" value="20" dir="ltr" style="text-align: left; direction: ltr;">
<div class="help-text">زمان تأخیر بین تکه‌ها (میلی‌ثانیه)</div>
</div>
</div>
</div>
</div>

<div class="section">
<div class="toggle">
<label class="switch">
<input type="checkbox" id="filter_enabled">
<span class="slider"></span>
</label>
<label>فیلتر کانفیگ‌ها بر اساس شبکه و امنیت</label>
</div>

<div id="filter_settings">
<div class="grid">
<div>
<label>نوع شبکه</label>
<select id="filterNetwork">
<option value="all">همه انواع</option>
<option value="tcp">TCP</option>
<option value="ws">WebSocket</option>
<option value="grpc">gRPC</option>
<option value="http">HTTP</option>
<option value="https">HTTPS</option>
<option value="udp">UDP</option>
</select>
<div class="help-text">فیلتر کانفیگ‌ها بر اساس نوع شبکه</div>
</div>
<div>
<label>نوع امنیت</label>
<select id="filterSecurity">
<option value="all">همه</option>
<option value="tls">TLS</option>
<option value="reality">Reality</option>
<option value="none">بدون امنیت</option>
</select>
<div class="help-text">فیلتر کانفیگ‌ها بر اساس نوع امنیت</div>
</div>
</div>
</div>
</div>

<div class="limit-section">
<div class="grid">
<div>
<label>محدودیت کانفیگ</label>
<select id="limit">
    <option value="all">همه کانفیگ‌ها</option>
    <option value="50">۵۰ کانفیگ</option>
    <option value="100" selected>۱۰۰ کانفیگ (پیشفرض)</option>
    <option value="150">۱۵۰ کانفیگ</option>
    <option value="200">۲۰۰ کانفیگ</option>
    <option value="250">۲۵۰ کانفیگ</option>
    <option value="300">۳۰۰ کانفیگ</option>
    <option value="400">۴۰۰ کانفیگ</option>
    <option value="500">۵۰۰ کانفیگ</option>
</select>
<div class="help-text">تعداد کانفیگ‌هایی که تولید می‌شوند را انتخاب کنید (کانفیگ‌ها به صورت تصادفی از تمام پورت‌های موجود انتخاب می‌شوند)</div>
</div>
</div>
</div>

<button class="btn-save" onclick="saveSettings()">ذخیره تنظیمات</button>
<button class="btn-reset" onclick="resetSettings()">بازنشانی تنظیمات</button>

<label>آدرس سابسکریپت (V2Ray)</label>
<input id="subscribe_v2ray" readonly>
<button class="btn-copy" onclick="copyToClipboard('subscribe_v2ray')">کپی سابسکریپت V2Ray</button>

<label>آدرس سابسکریپت (V2RayCustom)</label>
<input id="subscribe_v2raycustom" readonly>
<button class="btn-copy" onclick="copyToClipboard('subscribe_v2raycustom')">کپی سابسکریپت V2RayCustom</button>

<label>آدرس سابسکریپت (ClashMeta)</label>
<input id="subscribe_clash" readonly>
<button class="btn-copy" onclick="copyToClipboard('subscribe_clash')">کپی سابسکریپت ClashMeta</button>

<label>آدرس سابسکریپت (SingBox) v1.15.0+</label>
<input id="subscribe_singbox" readonly>
<button class="btn-copy" onclick="copyToClipboard('subscribe_singbox')">کپی سابسکریپت SingBox</button>
</div>

<footer>نسخه ۲.۵.۸</footer>
<div id="alert" class="alert"></div>
</div>
<script>
function showAlert(message, isError) {
    var alert = document.getElementById('alert');
    alert.textContent = message;
    alert.className = isError ? 'alert error' : 'alert';
    alert.classList.add('show');
    setTimeout(function () {
        alert.classList.remove('show');
    }, 3000);
}

function toggleSection(sectionId) {
    var enabled = document.getElementById(sectionId + '_enabled').checked;
    document.getElementById(sectionId + '_settings').style.display = enabled ? 'block' : 'none';
}

function toggleAccordion(id) {
    var content = document.getElementById(id + 'Content');
    var icon = document.getElementById(id + 'Icon');
    content.classList.toggle('open');
    icon.textContent = content.classList.contains('open') ? '▲' : '▼';
}

async function saveSettings() {
    try {
        var data = {
            sourceFilter: document.getElementById('sourceFilter').value || 'telegram',
            smartMixerEnabled: document.getElementById('smartMixerEnabled').checked,
            optimizerEnabled: document.getElementById('optimizerEnabled').checked,
            limit: document.getElementById('limit').value || '100',
            dns: document.getElementById('dns').value,
            direct: document.getElementById('direct').value,
            cleanip: document.getElementById('cleanip').value,
            domain: document.getElementById('domain').value,
            sni: document.getElementById('sni').value,
            alpn: document.getElementById('alpn').value,
            fingerprint: document.getElementById('fingerprint').value,
            ipver: document.getElementById('ipver').value,
            network: document.getElementById('network').value,
            tls: document.getElementById('tls').value,
            udp: document.getElementById('udp').value,
            filter_enabled: document.getElementById('filter_enabled').checked,
            filterNetwork: document.getElementById('filterNetwork').value,
            filterSecurity: document.getElementById('filterSecurity').value,
            protocols: {
                vless: document.getElementById('protocol_vless').checked,
                ss: document.getElementById('protocol_ss').checked,
                hysteria2: document.getElementById('protocol_hysteria2').checked,
                vmess: document.getElementById('protocol_vmess').checked,
                trojan: document.getElementById('protocol_trojan').checked
            },
            fragment: {
                enabled: document.getElementById('fragment_enabled').checked,
                packets: document.getElementById('frag_packets').value,
                length: document.getElementById('frag_length').value,
                interval: document.getElementById('frag_interval').value,
                sleep: document.getElementById('frag_sleep').value
            }
        };

        var response = await fetch('/api/settings', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify(data)
        });

        if (response.ok) {
            showAlert('تنظیمات با موفقیت ذخیره شد!');
            generateSubscribe();
        } else {
            showAlert('خطا در ذخیره تنظیمات!', true);
        }
    } catch (error) {
        showAlert('خطا در ذخیره تنظیمات!', true);
    }
}

async function resetSettings() {
    var alertOverlay = document.createElement('div');
    alertOverlay.style.position = 'fixed';
    alertOverlay.style.top = '0';
    alertOverlay.style.left = '0';
    alertOverlay.style.width = '100%';
    alertOverlay.style.height = '100%';
    alertOverlay.style.backgroundColor = 'rgba(0, 0, 0, 0.7)';
    alertOverlay.style.display = 'flex';
    alertOverlay.style.justifyContent = 'center';
    alertOverlay.style.alignItems = 'center';
    alertOverlay.style.zIndex = '10000';

    var alertBox = document.createElement('div');
    alertBox.style.background = 'linear-gradient(135deg, #ef4444 0%, #dc2626 100%)';
    alertBox.style.padding = '25px';
    alertBox.style.borderRadius = '15px';
    alertBox.style.boxShadow = '0 4px 20px rgba(0, 0, 0, 0.3)';
    alertBox.style.color = 'white';
    alertBox.style.textAlign = 'center';
    alertBox.style.maxWidth = '400px';
    alertBox.style.width = '90%';

    var message = document.createElement('p');
    message.textContent = 'آیا مطمئن هستید که می‌خواهید همه تنظیمات را بازنشانی کنید؟';
    message.style.marginBottom = '20px';
    message.style.fontSize = '16px';
    message.style.fontWeight = '600';

    var buttonContainer = document.createElement('div');
    buttonContainer.style.display = 'flex';
    buttonContainer.style.gap = '15px';
    buttonContainer.style.justifyContent = 'center';

    var confirmButton = document.createElement('button');
    confirmButton.textContent = 'بله';
    confirmButton.style.padding = '10px 20px';
    confirmButton.style.borderRadius = '8px';
    confirmButton.style.background = 'linear-gradient(135deg, #ef4444 0%, #dc2626 100%)';
    confirmButton.style.border = '2px solid white';
    confirmButton.style.color = 'white';
    confirmButton.style.cursor = 'pointer';
    confirmButton.style.fontWeight = '600';

    var cancelButton = document.createElement('button');
    cancelButton.textContent = 'خیر';
    cancelButton.style.padding = '10px 20px';
    cancelButton.style.border = 'none';
    cancelButton.style.borderRadius = '8px';
    cancelButton.style.background = 'linear-gradient(135deg, #22c55e 0%, #16a34a 100%)';
    cancelButton.style.color = 'white';
    cancelButton.style.cursor = 'pointer';
    cancelButton.style.fontWeight = '600';

    buttonContainer.appendChild(confirmButton);
    buttonContainer.appendChild(cancelButton);
    alertBox.appendChild(message);
    alertBox.appendChild(buttonContainer);
    alertOverlay.appendChild(alertBox);
    document.body.appendChild(alertOverlay);

    return new Promise(function (resolve) {
        confirmButton.onclick = function () {
            document.body.removeChild(alertOverlay);
            resolve(true);
        };
        cancelButton.onclick = function () {
            document.body.removeChild(alertOverlay);
            resolve(false);
        };
        alertOverlay.onclick = function (e) {
            if (e.target === alertOverlay) {
                document.body.removeChild(alertOverlay);
                resolve(false);
            }
        };
    }).then(async function (confirmed) {
        if (confirmed) {
            document.getElementById('sourceFilter').value = 'telegram';
            document.getElementById('smartMixerEnabled').checked = false;
            document.getElementById('optimizerEnabled').checked = false;
            document.getElementById('limit').value = '100';
            document.getElementById('dns').value = '';
            document.getElementById('direct').value = '';
            document.getElementById('cleanip').value = '';
            document.getElementById('domain').value = '';
            document.getElementById('sni').value = '';
            document.getElementById('alpn').value = 'none';
            document.getElementById('fingerprint').value = 'none';
            document.getElementById('ipver').value = 'none';
            document.getElementById('network').value = 'none';
            document.getElementById('tls').value = 'none';
            document.getElementById('udp').value = 'none';
            document.getElementById('filter_enabled').checked = false;
            document.getElementById('general_enabled').checked = true;
            document.getElementById('filterNetwork').value = 'all';
            document.getElementById('filterSecurity').value = 'all';

            document.getElementById('protocol_vless').checked = true;
            document.getElementById('protocol_ss').checked = true;
            document.getElementById('protocol_hysteria2').checked = true;
            document.getElementById('protocol_vmess').checked = true;
            document.getElementById('protocol_trojan').checked = true;

            document.getElementById('fragment_enabled').checked = false;
            document.getElementById('frag_packets').value = '2-4';
            document.getElementById('frag_length').value = '80-150';
            document.getElementById('frag_interval').value = '20-40';
            document.getElementById('frag_sleep').value = '20';

            toggleSection('general');
            toggleSection('fragment');
            toggleSection('filter');

            try {
                await fetch('/api/settings', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({})
                });
                showAlert('تنظیمات با موفقیت بازنشانی شد!');
                generateSubscribe();
            } catch (error) {
                showAlert('خطا در بازنشانی تنظیمات!', true);
            }
        } else {
            showAlert('بازنشانی لغو شد', false);
        }
    });
}

function generateSubscribe() {
    var baseUrl = window.location.origin;
    document.getElementById('subscribe_v2ray').value = baseUrl + '/api/configs';
    document.getElementById('subscribe_v2raycustom').value = baseUrl + '/api/configs?format=v2raycustom';
    document.getElementById('subscribe_clash').value = baseUrl + '/api/configs?format=clash';
    document.getElementById('subscribe_singbox').value = baseUrl + '/api/configs?format=singbox';
}

async function copyToClipboard(elementId) {
    try {
        var copyText = document.getElementById(elementId);
        copyText.select();
        copyText.setSelectionRange(0, 99999);
        await navigator.clipboard.writeText(copyText.value);
        showAlert('در کلیپ‌بورد کپی شد!');
    } catch (error) {
        showAlert('خطا در کپی!', true);
    }
}

async function loadSettings() {
    try {
        var response = await fetch('/api/settings');
        var s = await response.json();

        if (s) {
            document.getElementById('sourceFilter').value = s.sourceFilter || 'telegram';
            document.getElementById('smartMixerEnabled').checked = s.smartMixerEnabled || false;
            document.getElementById('optimizerEnabled').checked = s.optimizerEnabled || false;
            document.getElementById('limit').value = s.limit || '100';
            document.getElementById('dns').value = s.dns || '';
            document.getElementById('direct').value = s.direct || '';
            document.getElementById('cleanip').value = s.cleanip || '';
            document.getElementById('domain').value = s.domain || '';
            document.getElementById('sni').value = s.sni || '';
            document.getElementById('alpn').value = s.alpn || 'none';
            document.getElementById('fingerprint').value = s.fingerprint || 'none';
            document.getElementById('ipver').value = s.ipver || 'none';
            document.getElementById('network').value = s.network || 'none';
            document.getElementById('tls').value = s.tls || 'none';
            document.getElementById('udp').value = s.udp || 'none';
            document.getElementById('filter_enabled').checked = s.filter_enabled === true;
            document.getElementById('filterNetwork').value = s.filterNetwork || 'all';
            document.getElementById('filterSecurity').value = s.filterSecurity || 'all';

            if (s.protocols) {
                document.getElementById('protocol_vless').checked = s.protocols.vless !== false;
                document.getElementById('protocol_ss').checked = s.protocols.ss !== false;
                document.getElementById('protocol_hysteria2').checked = s.protocols.hysteria2 !== false;
                document.getElementById('protocol_vmess').checked = s.protocols.vmess !== false;
                document.getElementById('protocol_trojan').checked = s.protocols.trojan !== false;
            }

            if (s.fragment) {
                document.getElementById('fragment_enabled').checked = s.fragment.enabled || false;
                document.getElementById('frag_packets').value = s.fragment.packets || '2-4';
                document.getElementById('frag_length').value = s.fragment.length || '80-150';
                document.getElementById('frag_interval').value = s.fragment.interval || '20-40';
                document.getElementById('frag_sleep').value = s.fragment.sleep || '20';
            }
        }

        toggleSection('general');
        toggleSection('fragment');
        toggleSection('filter');
        generateSubscribe();

    } catch (error) {
        toggleSection('general');
        toggleSection('fragment');
        toggleSection('filter');
        generateSubscribe();
    }
}

document.getElementById('general_enabled').addEventListener('change', function () { toggleSection('general'); });
document.getElementById('fragment_enabled').addEventListener('change', function () { toggleSection('fragment'); });
document.getElementById('filter_enabled').addEventListener('change', function () { toggleSection('filter'); });

window.onload = loadSettings;
</script>
</body>
</html>`;
}