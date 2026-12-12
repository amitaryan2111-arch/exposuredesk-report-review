'use strict';

const field = id => document.getElementById(id);
const severityNames = {
  critical: 'Critical', high: 'High', medium: 'Medium',
  low: 'Low', info: 'Informational', unknown: 'Unknown',
};
const severityOrder = Object.keys(severityNames);
const pageSize = 25;
const maxReportBytes = 10 * 1024 * 1024;
let findings = [];
let page = 0;
let loadId = 0;

function setStatus(message, isError = false) {
  field('status').textContent = message;
  field('status').toggleAttribute('data-error', isError);
}

function showFinding(finding) {
  field('detail-title').textContent = finding.name || 'Unnamed finding';
  const port = formatPort(finding);
  const plugin = finding.pluginId && `Plugin ${finding.pluginId}`;
  const meta = [finding.hostIp, port, plugin, ...finding.cves].filter(Boolean);
  field('detail-meta').textContent = meta.join(' · ');
  field('detail-description').textContent = finding.description || finding.synopsis || 'No description in this report.';
  field('detail-solution').textContent = finding.solution || 'No remediation in this report.';
  field('details').hidden = false;
  field('detail-title').focus();
}

function formatPort(finding) {
  return finding.port && finding.port !== '0'
    ? [finding.port, finding.protocol].filter(Boolean).join('/')
    : '';
}

function findingRow(finding) {
  const row = document.createElement('tr');
  const title = document.createElement('button');
  title.type = 'button';
  title.className = 'finding-link';
  title.textContent = finding.name || 'Unnamed finding';
  title.addEventListener('click', () => showFinding(finding));
  row.insertCell().append(title);

  const badge = document.createElement('span');
  badge.className = `severity severity-${finding.severity}`;
  badge.textContent = severityNames[finding.severity];
  row.insertCell().append(badge);
  row.insertCell().textContent = finding.hostIp || '—';
  row.insertCell().textContent = formatPort(finding) || '—';
  row.insertCell().textContent = finding.cvssScore ?? '—';
  return row;
}

function render() {
  const severity = field('severity').value;
  const search = field('query').value.trim().toLowerCase();
  const matches = findings.filter(finding =>
    (!severity || severity === finding.severity) && finding.searchText.includes(search)
  );
  const start = page * pageSize;
  const rows = matches.slice(start, start + pageSize).map(findingRow);
  if (!rows.length) {
    const row = document.createElement('tr');
    const cell = row.insertCell();
    cell.colSpan = 5;
    cell.textContent = findings.length ? 'No findings match these filters.' : 'This report contains no findings.';
    rows.push(row);
  }
  field('rows').replaceChildren(...rows);
  const end = Math.min(start + pageSize, matches.length);
  const range = start + 1 === end ? String(end) : `${start + 1}–${end}`;
  field('page-status').textContent = matches.length
    ? `${range} of ${matches.length}`
    : '0 results';
  field('previous').disabled = page === 0;
  field('next').disabled = start + pageSize >= matches.length;
}

async function loadReport(label, read) {
  const requestId = ++loadId;
  field('clear').hidden = false;
  setStatus('Reading report…');
  try {
    const xml = await read();
    if (requestId !== loadId) return;
    if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
      throw new Error('XML declarations for document types and entities are unsupported.');
    }
    const report = window.readNessusReport(xml, { strict: true, allowEmpty: true });
    findings = report.findings.map(finding => ({
      ...finding,
      searchText: [finding.name, finding.hostIp, finding.pluginId, formatPort(finding), ...finding.cves]
        .join(' ').toLowerCase(),
    })).sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));

    field('asset-count').textContent = report.scannedHosts.length;
    field('finding-count').textContent = findings.length;
    field('critical-count').textContent = findings.filter(finding => finding.severity === 'critical').length;
    field('high-count').textContent = findings.filter(finding => finding.severity === 'high').length;
    field('query').value = '';
    field('severity').value = '';
    page = 0;
    field('results').hidden = false;
    field('details').hidden = true;
    render();
    setStatus(label);
  } catch (error) {
    if (requestId !== loadId) return;
    const previous = field('results').hidden ? '' : ' The previous report is still displayed.';
    setStatus(`${error.message}${previous}`, true);
  }
}

field('report-file').addEventListener('change', event => {
  const file = event.target.files[0];
  if (!file) return;
  event.target.value = '';
  loadReport(file.name, () => {
    if (file.size > maxReportBytes) throw new Error('Choose a report of 10 MB or smaller.');
    return file.text();
  });
});

field('demo').addEventListener('click', () => {
  loadReport('Sample report · synthetic findings', async () => {
    const response = await fetch('examples/sample.nessus');
    if (!response.ok) throw new Error('The sample report is unavailable.');
    return response.text();
  });
});

field('clear').addEventListener('click', () => {
  loadId += 1;
  findings = [];
  field('rows').replaceChildren();
  for (const id of ['detail-title', 'detail-meta', 'detail-description', 'detail-solution']) {
    field(id).textContent = '';
  }
  field('query').value = '';
  field('severity').value = '';
  field('details').hidden = true;
  field('results').hidden = true;
  field('clear').hidden = true;
  field('report-file').focus();
  setStatus('');
});

for (const [id, event] of [['query', 'input'], ['severity', 'change']]) {
  field(id).addEventListener(event, () => {
    page = 0;
    field('details').hidden = true;
    render();
  });
}

for (const [id, offset] of [['previous', -1], ['next', 1]]) {
  field(id).addEventListener('click', () => {
    page += offset;
    field('details').hidden = true;
    render();
  });
}

field('theme').addEventListener('click', () => {
  const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = theme;
  field('theme').textContent = theme === 'dark' ? 'Light theme' : 'Dark theme';
});
