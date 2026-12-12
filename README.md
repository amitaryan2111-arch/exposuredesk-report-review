# ExposureDesk Report Review

ExposureDesk Report Review is a local workspace for analysts reviewing saved Nessus reports. Import a report, triage findings by severity or asset, and read the remediation recorded in the export.

![Dark theme showing the synthetic sample and severity counts](docs/report-review-dark.png)

[Light theme and remediation detail](docs/report-review-light.png)

## Run locally

With Python 3 installed, run this command from the repository root:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Open [the local workspace](http://127.0.0.1:8000) in a modern web browser. Select **Load sample report** to explore with synthetic data, or **Import Nessus report** to select a Nessus v2 XML export of up to 10 MB.

## Review a report

1. Use the summary to see asset coverage and counts of critical and high findings.
2. Filter by severity or search by title, asset, port, CVE, or plugin ID.
3. Select a finding for its imported description and remediation.
4. Switch between light and dark themes. Use **Clear report** to end the review.

Reports are parsed in browser memory. The included HTTP server serves static workspace files on the local machine. Report review has no network scanning, remote analysis, or AI runtime dependencies.

The workspace reuses the Nessus importer from Amit Aryan's ExposureDesk (AA-VAPT). The sample uses synthetic findings on documentation-only IP addresses.
