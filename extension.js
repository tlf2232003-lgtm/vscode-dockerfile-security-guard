"use strict";

const vscode = require("vscode");
const path = require("path");
const { auditDockerfile, auditCompose, detectFileType, formatSummaryMarkdown } = require("./analyzer");

const BROWSER_URL = "https://tlf2232003-lgtm.github.io/dev-finance-tools/dockerfile-security-checker.html";

function getTargetType(doc) {
  if (!doc) return null;
  if (doc.languageId === "dockerfile") return "dockerfile";
  if (doc.languageId === "dockercompose") return "compose";
  return detectFileType(doc.fileName);
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("dockerfile-security-guard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = "dockerfileSecurityGuard.showAuditSummary";

  function inspectDocument(doc) {
    const targetType = getTargetType(doc);
    if (!targetType) {
      statusBar.hide();
      return null;
    }
    const text = doc.getText();
    const report = targetType === "compose" ? auditCompose(text) : auditDockerfile(text);

    const diags = report.findings.map((f) => {
      const lineIdx = Math.max(0, Math.min(f.line - 1, doc.lineCount - 1));
      const range = doc.lineAt(lineIdx).range;
      const sev = f.severity === "critical" ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
      const d = new vscode.Diagnostic(range, "[" + f.ruleId + "] " + f.title + " — Fix: " + f.fixHint, sev);
      d.source = "Dockerfile Security Guard";
      d.code = f.ruleId;
      return d;
    });
    diagnostics.set(doc.uri, diags);

    const total = report.findings.length;
    if (report.critical > 0) {
      statusBar.text = "$(error) Docker Grade " + report.grade + " (" + report.critical + "C/" + report.high + "H/" + report.warn + "W)";
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
    } else if (report.high > 0) {
      statusBar.text = "$(warning) Docker Grade " + report.grade + " (" + report.high + "H/" + report.warn + "W)";
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.warningBackground");
    } else if (total > 0) {
      statusBar.text = "$(info) Docker Grade " + report.grade + " (" + report.warn + "W)";
      statusBar.backgroundColor = undefined;
    } else {
      statusBar.text = "$(check) Docker Grade A (Clean)";
      statusBar.backgroundColor = undefined;
    }
    statusBar.tooltip = "Dockerfile & Compose Security Guard — Click to view Audit Summary";
    statusBar.show();
    return report;
  }

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) inspectDocument(editor.document);
      else statusBar.hide();
    }),
    vscode.workspace.onDidChangeTextDocument((e) => {
      if (vscode.window.activeTextEditor && e.document === vscode.window.activeTextEditor.document) {
        inspectDocument(e.document);
      }
    }),
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (getTargetType(doc)) inspectDocument(doc);
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      diagnostics.delete(doc.uri);
    }),
    vscode.commands.registerCommand("dockerfileSecurityGuard.showAuditSummary", async () => {
      const editor = vscode.window.activeTextEditor;
      const targetType = editor ? getTargetType(editor.document) : null;
      if (!editor || !targetType) {
        vscode.window.showInformationMessage("Open a Dockerfile or docker-compose.yml file to view its audit summary.");
        return;
      }
      const report = inspectDocument(editor.document);
      const md = formatSummaryMarkdown(path.basename(editor.document.fileName), report);
      const doc = await vscode.workspace.openTextDocument({ content: md, language: "markdown" });
      await vscode.window.showTextDocument(doc, { preview: true, viewColumn: vscode.ViewColumn.Beside });
    }),
    vscode.commands.registerCommand("dockerfileSecurityGuard.openBrowserChecker", async () => {
      await vscode.env.openExternal(vscode.Uri.parse(BROWSER_URL));
    })
  );

  if (vscode.window.activeTextEditor) {
    inspectDocument(vscode.window.activeTextEditor.document);
  }
}

function deactivate() {}

module.exports = { activate, deactivate };
