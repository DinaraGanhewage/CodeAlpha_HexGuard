// CodeAlpha Task 3 — Static Vulnerable JavaScript Fixture (Do NOT execute in production)

const { exec } = require("child_process");

function renderUserGreeting(username) {
  // Cross-Site Scripting (XSS) DOM sink (CWE-79)
  const container = document.getElementById("greeting-banner");
  container.innerHTML = "Welcome back, " + username;
}

function queryInvoicesByClient(db, clientId) {
  // SQL Injection via string concatenation (CWE-89)
  return db.query("SELECT * FROM invoices WHERE client_id = '" + clientId + "'");
}

function runRepoReport(repoName) {
  // OS Command Injection via child_process.exec (CWE-78)
  exec("git log --oneline " + repoName);
}

function parseDynamicRule(ruleExpr) {
  // Code Injection via eval (CWE-95)
  return eval(ruleExpr);
}

module.exports = {
  renderUserGreeting,
  queryInvoicesByClient,
  runRepoReport,
  parseDynamicRule,
};
