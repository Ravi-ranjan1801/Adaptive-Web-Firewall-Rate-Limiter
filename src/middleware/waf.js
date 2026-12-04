import { setGatewayOverheadHeader } from '../services/requestTiming.js';

const RULES = [
  {
    id: 'sqli',
    category: 'sql_injection',
    score: 5,
    patterns: [
      /\bunion(?:\s|\/\*[\s\S]*?\*\/)+select\b/i,
      /(?:'|")\s*(?:or|and)\s+(?:['"]?\w+['"]?\s*=\s*['"]?\w+|[0-9]+\s*=\s*[0-9]+)/i,
      /\b(?:sleep|benchmark)\s*\(/i,
      /(?:--(?:\s|$)|\/\*[\s\S]*?\*\/)/
    ]
  },
  {
    id: 'xss',
    category: 'cross_site_scripting',
    score: 5,
    patterns: [
      /<\s*script\b/i,
      /\bon\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/i,
      /javascript\s*:/i,
      /<\s*(?:iframe|svg|object|embed)\b/i
    ]
  },
  {
    id: 'command-injection',
    category: 'command_injection',
    score: 5,
    patterns: [
      /(?:;|&&|\|\|)\s*(?:cat|curl|wget|bash|sh|powershell|cmd|whoami|id|nc|netcat)\b/i,
      /\$\([^)]*(?:cat|curl|wget|bash|sh|whoami|id)\b/i,
      /`[^`]*(?:cat|curl|wget|bash|sh|whoami|id)\b[^`]*`/i
    ]
  },
  {
    id: 'path-traversal',
    category: 'path_traversal',
    score: 5,
    patterns: [
      /(?:^|[\\/])\.\.(?:[\\/]|$)/,
      /(?:%2e){2}(?:%2f|%5c)/i
    ]
  }
];

const SCANNER_USER_AGENTS =
  /\b(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|ffuf|wpscan|acunetix|nessus|openvas|burp(?:\s|\/)|metasploit)\b/i;
const AUTOMATION_USER_AGENTS = /\b(?:headlesschrome|phantomjs|python-requests|go-http-client|httpclient)\b/i;
const SCANNER_PATHS = /(?:^|\/)(?:\.env|\.git|wp-login\.php|phpmyadmin|cgi-bin|actuator|server-status)(?:\/|$)/i;
const SAFE_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'connection',
  'content-length',
  'content-type',
  'host',
  'pragma',
  'upgrade-insecure-requests'
]);
const BLOCK_SCORE = 5;
const MAX_VALUES = 500;
const MAX_DEPTH = 8;

function decodeForInspection(value) {
  let decoded = value;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const next = decodeURIComponent(decoded.replace(/\+/g, ' '));
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  return decoded;
}

function collectValues(value, location, entries, depth = 0) {
  if (entries.length >= MAX_VALUES || depth > MAX_DEPTH || value == null) return;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    entries.push({ location, value: String(value) });
    return;
  }
  if (Buffer.isBuffer(value)) {
    entries.push({ location, value: value.toString('utf8') });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => collectValues(item, `${location}[${index}]`, entries, depth + 1));
    return;
  }
  if (typeof value === 'object') {
    for (const [key, nestedValue] of Object.entries(value)) {
      if (entries.length >= MAX_VALUES) break;
      entries.push({ location: `${location}.key`, value: key });
      collectValues(nestedValue, `${location}.${key}`, entries, depth + 1);
    }
  }
}

function createFinding(id, category, score, location) {
  return { id, category, score, location };
}

export function inspectRequest(req) {
  const entries = [];
  collectValues(req.query, 'query', entries);
  collectValues(req.params, 'params', entries);
  collectValues(req.body, 'body', entries);
  collectValues(req.path, 'path', entries);

  const userAgent = String(req.get?.('user-agent') ?? req.headers?.['user-agent'] ?? '');
  for (const [name, value] of Object.entries(req.headers ?? {})) {
    if (!SAFE_HEADERS.has(name.toLowerCase())) {
      collectValues(value, `header.${name.toLowerCase()}`, entries);
    }
  }

  const findings = [];
  const matched = new Set();
  for (const entry of entries) {
    const inspected = decodeForInspection(entry.value);
    for (const rule of RULES) {
      if (!matched.has(rule.id) && rule.patterns.some((pattern) => pattern.test(inspected))) {
        findings.push(createFinding(rule.id, rule.category, rule.score, entry.location));
        matched.add(rule.id);
      }
    }
  }

  if (SCANNER_USER_AGENTS.test(userAgent)) {
    findings.push(createFinding('scanner-user-agent', 'bot_scanner', 5, 'header.user-agent'));
  } else if (AUTOMATION_USER_AGENTS.test(userAgent)) {
    findings.push(createFinding('automated-user-agent', 'bot_signal', 2, 'header.user-agent'));
  } else if (!userAgent) {
    findings.push(createFinding('missing-user-agent', 'bot_signal', 1, 'header.user-agent'));
  }
  if (SCANNER_PATHS.test(decodeForInspection(String(req.path ?? req.url ?? '')))) {
    findings.push(createFinding('scanner-path', 'scanner_probe', 3, 'path'));
  }

  const score = findings.reduce((total, finding) => total + finding.score, 0);
  return { score, findings, blocked: score >= BLOCK_SCORE };
}

function logAnomalyFailure(logger, error, ip) {
  logger.error?.('Unable to persist WAF anomaly score; request inspection continues', {
    error: error.message,
    ip
  });
}

export function createWafMiddleware({ anomalyScorer, telemetry, logger = console } = {}) {
  if (!anomalyScorer) throw new TypeError('anomalyScorer is required');

  return function wafMiddleware(req, res, next) {
    const result = inspectRequest(req);
    if (result.findings.length > 0) {
      void anomalyScorer.record(req.ip, result.score, 'waf')
        .catch((error) => logAnomalyFailure(logger, error, req.ip));
    }

    if (!result.blocked) {
      return next();
    }

    req.wafThreat = true;
    telemetry?.recordWafBlock({
      req,
      findings: result.findings,
      score: result.score
    });
    setGatewayOverheadHeader(req, res);
    return res.status(403).json({
      error: 'forbidden',
      message: 'Request blocked by the application firewall',
      threat: {
        score: result.score,
        findings: result.findings
      },
      requestId: req.id
    });
  };
}
