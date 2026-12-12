(function () {
  'use strict';

  const severities = ['info', 'low', 'medium', 'high', 'critical'];
  const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

  function sanitizePluginId(value) {
    return String(value ?? '').replace(/[^a-zA-Z0-9._:-]/g, '').slice(0, 80);
  }

  function sanitizePort(value) {
    const port = String(value ?? '').trim();
    return /^\d{1,5}$/.test(port) && Number(port) <= 65535 ? String(Number(port)) : '';
  }

  function reportedNessusSeverity(risk) {
    const label = (risk || '').trim().toLowerCase();
    if (label === 'none' || label === 'informational') return 'info';
    return severities.includes(label) ? label : 'unknown';
  }

  function readNessusReport(input, { allowEmpty = false, strict = false } = {}) {
    const doc = typeof input === 'string' ? new DOMParser().parseFromString(input, 'text/xml') : input;
    if (doc.querySelector('parsererror')) throw new Error('The report is not valid XML.');
    if (strict && doc.documentElement?.localName !== 'NessusClientData_v2') {
      throw new Error('This XML is not a Nessus export.');
    }
    const reportHosts = doc.querySelectorAll(strict ? 'NessusClientData_v2 > Report > ReportHost' : 'ReportHost');
    if (!reportHosts.length) throw new Error('No hosts found in this Nessus report.');

    const findings = [];
    const hosts = new Set();
    const scannedHosts = new Set();
    let lastFinished = 0;
    for (const host of reportHosts) {
      const hostIp = host.querySelector('HostProperties tag[name="host-ip"]')?.textContent.trim();
      const hostName = host.getAttribute('name')?.trim() || 'Unknown';
      const scanHost = hostIp || hostName;
      scannedHosts.add(scanHost);
      const end = host.querySelector('HostProperties tag[name="HOST_END_TIMESTAMP"]')?.textContent.trim();
      if (/^\d{1,10}$/.test(end || '')) lastFinished = Math.max(lastFinished, Number(end));
      const records = [];
      for (const item of host.querySelectorAll(strict ? ':scope > ReportItem' : 'ReportItem')) {
        const value = name => item.querySelector(name)?.textContent.trim() || '';
        const idx = findings.length + records.length;
        const scores = [['4.0', value('cvss4_base_score')], ['3.x', value('cvss3_base_score')], ['2.0', value('cvss_base_score')]];
        const [cvssVersion, cvssScore] = scores.find(([, score]) => /^\d+(?:\.\d+)?$/.test(score) && Number(score) <= 10) || ['', null];
        const rawSeverity = item.getAttribute('severity')?.trim();
        const riskFactor = value('risk_factor');
        const severity = strict
          ? (/^[0-4]$/.test(rawSeverity || '') ? severities[Number(rawSeverity)] : reportedNessusSeverity(riskFactor))
          : (severities[Number.parseInt(rawSeverity || '0', 10)] || 'info');
        records.push({
          id: 'id' + (idx + 2),
          idx,
          scanHost,
          pluginId: sanitizePluginId(item.getAttribute('pluginID')),
          name: item.getAttribute('pluginName') || '',
          severity,
          synopsis: value('synopsis'),
          description: value('description'),
          solution: value('solution'),
          riskFactor,
          pluginOutput: value('plugin_output'),
          seeAlso: value('see_also'),
          cves: [...new Set(Array.from(item.querySelectorAll('cve'), cve => cve.textContent.trim().toUpperCase())
            .filter(cve => /^CVE-\d{4}-\d{4,}$/.test(cve)))],
          cvssScore: cvssScore === null ? null : Number(cvssScore),
          cvssVersion,
          port: sanitizePort(item.getAttribute('port')),
          protocol: item.getAttribute('protocol') || '',
          service: item.getAttribute('svc_name') || '',
        });
      }

      // Older exports can place the asset IP in a plugin's output instead of HostProperties.
      let asset = hostIp || hostName;
      if (!strict && !hostIp && !ipv4.test(hostName) && !hostName.includes(':')) {
        for (const finding of records) {
          const address = finding.pluginOutput.match(/^(\d{1,3}(?:\.\d{1,3}){3})/) ||
            finding.pluginOutput.match(/(\d{1,3}(?:\.\d{1,3}){3})\s*\((?:tcp|udp)/);
          if (address) {
            asset = address[1];
            break;
          }
        }
      }
      hosts.add(asset);
      for (const finding of records) {
        finding.hostIp = asset;
        findings.push(finding);
      }
    }

    if (!findings.length && !allowEmpty) throw new Error('No findings found in this Nessus report.');
    const assets = [...hosts];
    const target = assets.length === 1 ? assets[0] : assets[0] + ' + ' + (assets.length - 1) + ' more (' + assets.length + ' hosts)';
    return {
      findings, hosts: assets, target, scannedHosts: [...scannedHosts],
      scanDate: lastFinished ? new Date(lastFinished * 1000).toISOString() : '',
    };
  }

  Object.assign(window, { readNessusReport, reportedNessusSeverity, sanitizePluginId, sanitizePort });
})();
