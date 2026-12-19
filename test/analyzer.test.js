"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { auditDockerfile, auditCompose, detectFileType, formatSummaryMarkdown } = require("../analyzer");

test("clean Dockerfile scores 100 and Grade A", () => {
  const df = [
    "FROM python:3.12-slim@sha256:123456",
    "WORKDIR /app",
    "COPY requirements.txt .",
    "RUN pip install --no-cache-dir -r requirements.txt",
    "COPY . .",
    "USER 10001",
    "HEALTHCHECK CMD true",
    "CMD [\"python\", \"app.py\"]",
  ].join("\n");
  const rep = auditDockerfile(df);
  assert.equal(rep.grade, "A");
  assert.equal(rep.score, 100);
  assert.equal(rep.findings.length, 0);
});

test("risky Dockerfile detects critical, high, and bloat rules", () => {
  const df = [
    "FROM ubuntu:latest",
    "ENV DB_PASSWORD=supersecret",
    "RUN curl -fsSL https://example.com/install.sh | bash",
    "RUN sudo chmod 777 /app",
    "RUN apt-get update && apt-get install -y curl",
    "RUN pip install requests",
    "ADD https://example.com/a.tar.gz /tmp/",
    "EXPOSE 22",
  ].join("\n");
  const rep = auditDockerfile(df);
  const ids = new Set(rep.findings.map((f) => f.ruleId));
  for (const r of ["DF001", "DF002", "DF003", "DF004", "DF005", "DF006", "DF007", "DF008", "DF010", "DF011", "DF012", "DF014", "DF015"]) {
    assert.ok(ids.has(r), "Expected rule " + r);
  }
  assert.equal(rep.grade, "F");
});

test("clean Compose file gets Grade A", () => {
  const yml = [
    "services:",
    "  api:",
    "    image: node:20-alpine",
    "    user: '10001:10001'",
    "    environment:",
    "      API_KEY: ${API_KEY}",
  ].join("\n");
  const rep = auditCompose(yml);
  assert.equal(rep.grade, "A");
  assert.equal(rep.findings.length, 0);
});

test("risky Compose file detects all DC rules", () => {
  const yml = [
    "services:",
    "  app:",
    "    image: python:latest",
    "    privileged: true",
    "    network_mode: host",
    "    user: root",
    "    volumes:",
    "      - /var/run/docker.sock:/var/run/docker.sock",
    "    cap_add:",
    "      - SYS_ADMIN",
    "    security_opt:",
    "      - seccomp:unconfined",
    "    environment:",
    "      POSTGRES_PASSWORD: plaintext_password",
  ].join("\n");
  const rep = auditCompose(yml);
  const ids = new Set(rep.findings.map((f) => f.ruleId));
  for (const r of ["DC001", "DC002", "DC003", "DC004", "DC005", "DC006", "DC007", "DC008"]) {
    assert.ok(ids.has(r), "Expected rule " + r);
  }
  assert.equal(rep.grade, "F");
});

test("detectFileType classifies Dockerfile and Compose filenames", () => {
  assert.equal(detectFileType("/repo/Dockerfile"), "dockerfile");
  assert.equal(detectFileType("/repo/Dockerfile.prod"), "dockerfile");
  assert.equal(detectFileType("/repo/app.dockerfile"), "dockerfile");
  assert.equal(detectFileType("/repo/docker-compose.yml"), "compose");
  assert.equal(detectFileType("/repo/compose.prod.yaml"), "compose");
  assert.equal(detectFileType("/repo/config.yaml"), null);
});

test("formatSummaryMarkdown outputs table and grade", () => {
  const rep = auditDockerfile("FROM ubuntu:latest\n");
  const md = formatSummaryMarkdown("Dockerfile", rep);
  assert.ok(md.includes("Grade:"));
  assert.ok(md.includes("DF004"));
});
