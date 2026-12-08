# Magic Byte Forensic Triage

An automated Python digital forensics triage tool designed to classify carved or extensionless files at the byte level using **File Signatures (Magic Numbers)**, detect **Extension Spoofing** attacks (e.g., an executable disguised as a `.pdf`), and compute **SHA-256** cryptographic hashes for chain-of-custody integrity.

## Key Capabilities
- **Magic Number Identification:** Inspects raw file headers (`FFD8FF`, `25504446`, `4D5A`, `89504E47`, etc.) independent of file extensions.
- **Extension Spoofing Detection:** Flags mismatches between a file's declared extension and its true binary signature.
- **Cryptographic Integrity:** Generates SHA-256 hashes and exports structured JSON evidence reports (`forensic_triage_report.json`).

## Usage
```bash
py forensic_triage.py