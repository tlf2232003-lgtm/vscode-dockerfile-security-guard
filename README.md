# Dockerfile & Compose Security Guard

100% offline security, image-bloat, and best-practice auditor for **Dockerfiles** and **Docker Compose** files directly inside VS Code and Cursor. Zero runtime dependencies and zero network calls.

## Features

- **24 Built-in Security & Bloat Rules**:
  - **Dockerfile**: Hardcoded ENV/ARG secrets, curl/wget piped to shell, running as root, unpinned `:latest` base images, remote/archive ADD, `chmod 777`, `sudo`, exposed SSH port 22, disabled TLS verification, missing `HEALTHCHECK`, heavy non-slim base images, `apt-get` / `pip` / `apk` cache bloat, and broad `COPY . .` cache busting.
  - **Docker Compose**: `privileged: true`, `/var/run/docker.sock` mounts, dangerous `cap_add` (`ALL`, `SYS_ADMIN`, etc.), `network_mode: host`, plaintext secrets in `environment`, unpinned images, explicit `user: root`, and unconfined security profiles.
- **Inline Diagnostics**: Error squiggles for Critical findings, Warning squiggles for High/Warn findings, with concrete fix hints.
- **Status Bar Grade Badge**: Live `A`–`F` security & bloat grade with issue counts.
- **Commands**:
  - `Dockerfile Security Guard: Show Audit Summary`
  - `Dockerfile Security Guard: Open Browser Checker`

## Ecosystem

- **Free Browser Checker**: https://tlf2232003-lgtm.github.io/dev-finance-tools/dockerfile-security-checker.html
- **Free Python CLI**: https://github.com/tlf2232003-lgtm/dockerfile-security-guard
- **Pro CI/CD & Monorepo Toolkit**: https://soldevtools.sell.app/product/dockerfile-security-ci-pro-v10

## License

MIT
