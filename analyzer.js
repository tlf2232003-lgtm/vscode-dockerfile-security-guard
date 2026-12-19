"use strict";

const SEVERITY_ORDER = { critical: 3, high: 2, warn: 1 };

const SECRET_KEY_RE =
  /(?:^|_)(?:password|passwd|pwd|secret|api_?key|private_?key|access_?key|auth_?token|bearer_?token|client_?secret|db_?pass(?:word)?|postgres_?password|mysql_?root_?password|mysql_?password|redis_?password|jwt_?secret|signing_?key|aws_?secret_?access_?key|github_?token|gitlab_?token|stripe_?secret|slack_?token)(?:$|_)/i;

const PLACEHOLDER_VALS = new Set([
  "",
  "changeme",
  "change_me",
  "example",
  "placeholder",
  "your_secret_here",
  "your_password_here",
  "dummy",
  "none",
  "null",
  "false",
  "true",
]);

const HEAVY_BASES = new Set([
  "python",
  "node",
  "ubuntu",
  "debian",
  "golang",
  "ruby",
  "openjdk",
  "php",
  "rust",
  "perl",
  "fedora",
  "centos",
  "amazonlinux",
]);

const DANGEROUS_CAPS = new Set([
  "ALL",
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "SYS_MODULE",
  "DAC_OVERRIDE",
  "DAC_READ_SEARCH",
  "NET_RAW",
]);

function isEnvSubstitution(val) {
  const v = String(val || "").trim().replace(/^['"]|['"]$/g, "");
  if (!v || PLACEHOLDER_VALS.has(v.toLowerCase())) return true;
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*(?::[-+?][^}]*)?\}?$/.test(v)) return true;
  return false;
}

function computeGrade(findings) {
  let critical = 0;
  let high = 0;
  let warn = 0;
  for (const f of findings) {
    if (f.severity === "critical") critical++;
    else if (f.severity === "high") high++;
    else warn++;
  }
  const score = Math.max(0, 100 - critical * 25 - high * 12 - warn * 4);
  let grade = "F";
  if (critical >= 2) grade = "F";
  else if (score >= 90 && critical === 0) grade = "A";
  else if (score >= 78 && critical === 0) grade = "B";
  else if (score >= 62) grade = "C";
  else if (score >= 45) grade = "D";
  return { score, grade, critical, high, warn };
}

function mergeDockerfileContinuations(text) {
  const rawLines = text.split(/\r?\n/);
  const logical = [];
  let i = 0;
  while (i < rawLines.length) {
    const stripped = rawLines[i].trim();
    if (!stripped || stripped.startsWith("#")) {
      i++;
      continue;
    }
    const startLine = i + 1;
    const buf = [stripped];
    while (buf[buf.length - 1].endsWith("\\") && i + 1 < rawLines.length) {
      buf[buf.length - 1] = buf[buf.length - 1].slice(0, -1).trimEnd();
      i++;
      const nxt = rawLines[i].trim();
      if (nxt.startsWith("#")) continue;
      buf.push(nxt);
    }
    logical.push([startLine, buf.filter(Boolean).join(" ")]);
    i++;
  }
  return logical;
}

function parseKvPairs(rest) {
  const pairs = [];
  const re = /([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S*)/g;
  let m;
  while ((m = re.exec(rest)) !== null) {
    pairs.push([m[1], m[2].replace(/^['"]|['"]$/g, "")]);
  }
  if (pairs.length > 0) return pairs;
  const parts = rest.trim().split(/\s+/);
  if (parts.length >= 2 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(parts[0])) {
    pairs.push([parts[0], rest.trim().slice(parts[0].length).trim().replace(/^['"]|['"]$/g, "")]);
  }
  return pairs;
}

function auditDockerfile(text) {
  const findings = [];
  const instructions = mergeDockerfileContinuations(text);
  const stageAliases = new Set();
  let finalStageStart = 1;
  let finalStageUsers = [];
  let finalStageHasHealthcheck = false;
  let finalStageIsScratch = false;
  let seenDepInstall = false;

  const add = (line, ruleId, severity, category, title, snippet, fixHint) => {
    findings.push({ line, ruleId, severity, category, title, snippet: snippet.slice(0, 160), fixHint });
  };

  for (const [lineNo, instr] of instructions) {
    const firstSpace = instr.search(/\s/);
    const op = (firstSpace === -1 ? instr : instr.slice(0, firstSpace)).toUpperCase();
    const rest = firstSpace === -1 ? "" : instr.slice(firstSpace).trim();

    if (op === "FROM") {
      finalStageStart = lineNo;
      finalStageUsers = [];
      finalStageHasHealthcheck = false;
      seenDepInstall = false;
      const tokens = rest.split(/\s+/).filter((t) => t && !t.startsWith("--"));
      const image = tokens[0] || "";
      if (tokens.length >= 3 && tokens[1].toUpperCase() === "AS") {
        stageAliases.add(tokens[2].toLowerCase());
      }
      const imgLower = image.toLowerCase();
      finalStageIsScratch = imgLower === "scratch";
      if (imgLower !== "scratch" && !stageAliases.has(imgLower) && !image.startsWith("$")) {
        const hasDigest = imgLower.includes("@sha256:");
        const tagPart = imgLower.split("@")[0];
        const lastSeg = tagPart.split("/").pop() || "";
        const hasColon = lastSeg.includes(":");
        const tag = hasColon ? lastSeg.split(":").pop() : "";
        if (!hasDigest && (!hasColon || tag === "latest")) {
          add(
            lineNo,
            "DF004",
            "high",
            "security",
            "Unpinned base image tag in FROM",
            instr,
            "Pin an explicit version tag or immutable digest (e.g. FROM python:3.12-slim@sha256:...)."
          );
        }
        const baseName = lastSeg.split(":")[0];
        if (
          HEAVY_BASES.has(baseName) &&
          !["slim", "alpine", "distroless", "minimal", "micro", "scratch"].some((k) => tag.includes(k))
        ) {
          add(
            lineNo,
            "DF015",
            "warn",
            "bloat",
            "Heavy non-slim base image '" + image + "'",
            instr,
            "Switch to a smaller variant such as '" + baseName + ":...-slim' or '-alpine' to reduce image size."
          );
        }
      }
    } else if (op === "ENV" || op === "ARG") {
      for (const [k, v] of parseKvPairs(rest)) {
        if (SECRET_KEY_RE.test(k) && !isEnvSubstitution(v)) {
          add(
            lineNo,
            "DF001",
            "critical",
            "security",
            "Hardcoded secret in " + op + " '" + k + "'",
            op + " " + k + "=***REDACTED***",
            "Never bake secrets into image layers. Pass secrets at runtime or use BuildKit --mount=type=secret."
          );
        }
        if (k.toUpperCase() === "NODE_TLS_REJECT_UNAUTHORIZED" && v.trim() === "0") {
          add(lineNo, "DF009", "high", "security", "TLS verification disabled via NODE_TLS_REJECT_UNAUTHORIZED=0", instr, "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and configure trusted CA certificates.");
        }
        if (k.toUpperCase() === "PIP_TRUSTED_HOST" && v.trim()) {
          add(lineNo, "DF009", "high", "security", "TLS verification weakened via PIP_TRUSTED_HOST", instr, "Remove PIP_TRUSTED_HOST and use HTTPS with verified certificates.");
        }
      }
    } else if (op === "USER") {
      const userVal = rest.split(/\s+/)[0] || "";
      finalStageUsers.push([lineNo, userVal]);
    } else if (op === "HEALTHCHECK") {
      if (!rest.toUpperCase().startsWith("NONE")) finalStageHasHealthcheck = true;
    } else if (op === "EXPOSE") {
      const ports = Array.from(rest.matchAll(/\b(\d+)(?:\/(?:tcp|udp))?\b/g), (m) => m[1]);
      if (ports.includes("22")) {
        add(lineNo, "DF008", "high", "security", "SSH port 22 exposed in container image", instr, "Remove EXPOSE 22; use docker exec instead of running sshd inside containers.");
      }
    } else if (op === "ADD") {
      const args = rest.split(/\s+/).filter((t) => t && !t.startsWith("--"));
      if (args[0] && /^https?:\/\//i.test(args[0])) {
        add(lineNo, "DF005", "high", "security", "ADD used with remote URL", instr, "Replace ADD <url> with RUN curl -fsSL <url> -o file && sha256sum -c.");
      } else if (args[0] && /\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz|zip)$/i.test(args[0])) {
        add(lineNo, "DF005", "high", "security", "ADD used for local archive auto-extraction", instr, "Prefer COPY and explicit extraction so archive contents are transparent.");
      }
      if (args.length >= 2 && (args[0] === "." || args[0] === "./") && !seenDepInstall) {
        add(lineNo, "DF016", "warn", "bloat", "Broad ADD . before dependency installation", instr, "Copy lockfiles/manifests first and install dependencies before copying source.");
      }
    } else if (op === "COPY") {
      const args = rest.split(/\s+/).filter((t) => t && !t.startsWith("--"));
      if (args.length >= 2 && (args[0] === "." || args[0] === "./") && !seenDepInstall) {
        add(lineNo, "DF016", "warn", "bloat", "Broad COPY . before dependency installation", instr, "Copy dependency manifests and install packages before COPY . . for better layer caching.");
      }
    } else if (op === "RUN") {
      if (/\b(apt-get|apt|pip|pip3|npm|yarn|pnpm|apk|poetry|uv|bundle|composer|cargo|go\s+mod)\b/.test(rest)) {
        seenDepInstall = true;
      }
      if (/(?:curl|wget)[^|&;]*\|\s*(?:sudo\s+)?(?:ba|da|z|a|k)?sh\b/i.test(rest)) {
        add(lineNo, "DF002", "critical", "security", "Piping remote script directly into shell", instr, "Download the script, verify its SHA-256 checksum, then execute it.");
      }
      if (/\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b/.test(rest)) {
        add(lineNo, "DF006", "high", "security", "World-writable permissions (chmod 777) in RUN", instr, "Use least-privilege permissions such as chmod 755 or chmod 644.");
      }
      if (/(?:^|[;&|]\s*)sudo\s+/.test(rest)) {
        add(lineNo, "DF007", "high", "security", "Using sudo inside Dockerfile RUN instruction", instr, "Remove sudo; run build steps as root before switching to a non-root USER.");
      }
      if (/\bcurl\b[^\n;|&]*(?:\s-k\b|\s--insecure\b)|\bwget\b[^\n;|&]*--no-check-certificate\b/.test(rest)) {
        add(lineNo, "DF009", "high", "security", "TLS certificate verification disabled in download command", instr, "Remove -k/--insecure/--no-check-certificate and install ca-certificates.");
      }
      if (/\bapt-get\s+install\b/.test(rest)) {
        if (!rest.includes("--no-install-recommends")) {
          add(lineNo, "DF010", "warn", "bloat", "apt-get install missing --no-install-recommends", instr, "Add --no-install-recommends to apt-get install to reduce image size.");
        }
        if (!/rm\s+-rf\s+\/var\/lib\/apt\/lists\/\*/.test(rest)) {
          add(lineNo, "DF011", "warn", "bloat", "apt-get install without cleaning /var/lib/apt/lists/*", instr, "Chain '&& rm -rf /var/lib/apt/lists/*' in the same RUN layer.");
        }
      }
      if (/\bpip3?\s+install\b/.test(rest) && !rest.includes("--no-cache-dir") && !rest.includes("--mount=type=cache")) {
        add(lineNo, "DF012", "warn", "bloat", "pip install without --no-cache-dir", instr, "Add --no-cache-dir to avoid caching wheels in image layers.");
      }
      if (/\bapk\s+add\b/.test(rest) && !rest.includes("--no-cache")) {
        add(lineNo, "DF013", "warn", "bloat", "apk add without --no-cache", instr, "Use 'apk add --no-cache ...' to keep Alpine images slim.");
      }
    }
  }

  if (instructions.length > 0 && !finalStageIsScratch) {
    if (finalStageUsers.length === 0) {
      add(finalStageStart, "DF003", "high", "security", "Container runs as root (no USER instruction in final stage)", "Missing USER instruction", "Create a non-root user and add 'USER appuser' before CMD/ENTRYPOINT.");
    } else {
      const [lastLine, lastUser] = finalStageUsers[finalStageUsers.length - 1];
      const head = lastUser.split(":")[0].trim().toLowerCase();
      if (head === "root" || head === "0") {
        add(lastLine, "DF003", "high", "security", "Final USER is root ('" + lastUser + "')", "USER " + lastUser, "Switch to a non-root user (e.g. USER 10001:10001) in the final stage.");
      }
    }
    if (!finalStageHasHealthcheck) {
      add(finalStageStart, "DF014", "warn", "reliability", "Missing HEALTHCHECK instruction", "No HEALTHCHECK defined", "Add a HEALTHCHECK instruction so orchestrators can verify container readiness.");
    }
  }

  findings.sort((a, b) => a.line - b.line || SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.ruleId.localeCompare(b.ruleId));
  return { fileType: "dockerfile", ...computeGrade(findings), findings };
}

function auditCompose(text) {
  const findings = [];
  const lines = text.split(/\r?\n/);

  const add = (line, ruleId, severity, category, title, snippet, fixHint) => {
    findings.push({ line, ruleId, severity, category, title, snippet: snippet.trim().slice(0, 160), fixHint });
  };

  let inCapAdd = false;
  let capAddIndent = 0;
  let inEnv = false;
  let envIndent = 0;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const idx = i + 1;
    const stripped = raw.trim();
    if (!stripped || stripped.startsWith("#")) continue;
    const indent = raw.length - raw.trimStart().length;

    if (inCapAdd && indent <= capAddIndent && !stripped.startsWith("-")) inCapAdd = false;
    if (inEnv && indent <= envIndent && !stripped.startsWith("-")) inEnv = false;

    if (/^privileged\s*:\s*true\b/i.test(stripped)) {
      add(idx, "DC001", "critical", "security", "Container runs in privileged mode", raw, "Remove 'privileged: true' and grant only minimal Linux capabilities.");
    }
    if (stripped.includes("/var/run/docker.sock") || stripped.includes("/run/docker.sock")) {
      add(idx, "DC002", "critical", "security", "Host Docker socket mounted into container", raw, "Remove /var/run/docker.sock mount; it grants root-equivalent host control.");
    }

    const capMatch = stripped.match(/^cap_add\s*:\s*(.*)$/);
    if (capMatch) {
      const tail = capMatch[1].trim();
      if (tail.startsWith("[")) {
        const caps = (tail.toUpperCase().match(/[A-Z_]+/g) || []).filter((c) => DANGEROUS_CAPS.has(c));
        if (caps.length > 0) {
          add(idx, "DC003", "critical", "security", "Dangerous Linux capability granted: " + caps.join(", "), raw, "Use 'cap_drop: [ALL]' and add only minimal required capabilities.");
        }
      } else {
        inCapAdd = true;
        capAddIndent = indent;
      }
      continue;
    }

    if (inCapAdd && stripped.startsWith("-")) {
      const capVal = stripped.replace(/^-/, "").trim().replace(/^['"]|['"]$/g, "").toUpperCase();
      if (DANGEROUS_CAPS.has(capVal)) {
        add(idx, "DC003", "critical", "security", "Dangerous Linux capability granted: " + capVal, raw, "Remove this capability and use 'cap_drop: [ALL]'.");
      }
    }

    const nsMatch = stripped.match(/^(network_mode|pid|ipc)\s*:\s*['"]?host['"]?\b/i);
    if (nsMatch) {
      add(idx, "DC004", "high", "security", "Host namespace sharing enabled (" + nsMatch[1] + ": host)", raw, "Remove '" + nsMatch[1] + ": host' and use isolated bridge networks.");
    }

    if (/^environment\s*:\s*$/.test(stripped)) {
      inEnv = true;
      envIndent = indent;
      continue;
    }

    if (inEnv) {
      if (stripped.startsWith("-")) {
        const item = stripped.replace(/^-/, "").trim().replace(/^['"]|['"]$/g, "");
        const eq = item.indexOf("=");
        if (eq !== -1) {
          const k = item.slice(0, eq).trim();
          const v = item.slice(eq + 1);
          if (SECRET_KEY_RE.test(k) && !isEnvSubstitution(v)) {
            add(idx, "DC005", "high", "security", "Plaintext secret in Compose environment '" + k + "'", "- " + k + "=***REDACTED***", "Use Docker secrets or variable substitution (${" + k + "}).");
          }
        }
      } else if (stripped.includes(":")) {
        const colon = stripped.indexOf(":");
        const k = stripped.slice(0, colon).trim();
        const v = stripped.slice(colon + 1);
        if (SECRET_KEY_RE.test(k) && !isEnvSubstitution(v)) {
          add(idx, "DC005", "high", "security", "Plaintext secret in Compose environment '" + k + "'", k + ": ***REDACTED***", "Use Docker secrets or variable substitution (${" + k + "}).");
        }
      }
    }

    const imgMatch = stripped.match(/^image\s*:\s*['"]?([^\s'"]+)['"]?/);
    if (imgMatch) {
      const img = imgMatch[1];
      if (!img.startsWith("$") && !img.toLowerCase().includes("@sha256:")) {
        const lastSeg = img.split("/").pop() || "";
        if (!lastSeg.includes(":") || lastSeg.toLowerCase().endsWith(":latest")) {
          add(idx, "DC006", "high", "security", "Unpinned Compose service image '" + img + "'", raw, "Pin an explicit version tag or digest (e.g. postgres:16.4-alpine).");
        }
      }
    }

    if (/^user\s*:\s*['"]?(?:root|0)(?::(?:root|0))?['"]?\s*$/i.test(stripped)) {
      add(idx, "DC007", "high", "security", "Compose service explicitly runs as root user", raw, "Set a non-root UID:GID (e.g. user: '10001:10001').");
    }

    if (/(?:seccomp|apparmor)\s*[:=]\s*unconfined/i.test(stripped)) {
      add(idx, "DC008", "high", "security", "Container security profile disabled (unconfined)", raw, "Remove unconfined seccomp/apparmor overrides and enforce 'no-new-privileges:true'.");
    }
  }

  findings.sort((a, b) => a.line - b.line || SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.ruleId.localeCompare(b.ruleId));
  return { fileType: "compose", ...computeGrade(findings), findings };
}

function detectFileType(fileName) {
  const base = String(fileName || "").split(/[\\/]/).pop().toLowerCase();
  if (base === "dockerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) return "dockerfile";
  if (base.includes("compose") && (base.endsWith(".yml") || base.endsWith(".yaml"))) return "compose";
  return null;
}

function formatSummaryMarkdown(fileName, report) {
  const lines = [
    "# Dockerfile & Compose Security Guard — Audit Summary",
    "",
    "- **File:** " + "\x60" + fileName + "\x60",
    "- **Type:** " + report.fileType,
    "- **Grade:** **" + report.grade + "** (" + report.score + "/100)",
    "- **Issues:** " + report.critical + " Critical, " + report.high + " High, " + report.warn + " Warn",
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("No security or image-bloat issues detected.");
  } else {
    lines.push("| Line | Severity | Rule | Issue | Fix Hint |");
    lines.push("| :---: | :---: | :---: | --- | --- |");
    for (const f of report.findings) {
      lines.push("| " + f.line + " | **" + f.severity.toUpperCase() + "** | " + "\x60" + f.ruleId + "\x60" + " | " + f.title.replace(/\|/g, "\\|") + " | " + f.fixHint.replace(/\|/g, "\\|") + " |");
    }
  }
  lines.push("");
  lines.push("---");
  lines.push("Want monorepo scanning, MB bloat savings estimates, SARIF 2.1.0 & HTML reports? Check out [Dockerfile & Compose Security Pro](https://soldevtools.sell.app/product/dockerfile-security-ci-pro-v10).");
  return lines.join("\n");
}

module.exports = {
  auditDockerfile,
  auditCompose,
  computeGrade,
  detectFileType,
  formatSummaryMarkdown,
};
