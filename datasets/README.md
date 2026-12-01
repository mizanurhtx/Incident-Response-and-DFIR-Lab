# Datasets

The canonical synthetic evidence files for this lab live in `../evidence/` (`windows-events.jsonl`, `auth-events.jsonl`, `network-connections.csv`, `file-metadata.csv`, `timeline.csv`).

This `datasets/` folder holds extended synthetic datasets that supplement the canonical evidence. In v1.0.0 it contains one file:

- `dns-queries.csv` — synthetic DNS query records for 2026-11-30 (UTC), covering the DNS lookups behind the network connections in `evidence/network-connections.csv`. Same IOC set (203.0.113.45, 203.0.113.78, `evil-example.com`, `mail-evil-example.com`). All records are synthetic.

Future releases will add larger samples here (see `README.md` Roadmap). Files in this folder are not duplicated in `evidence/`; each dataset is kept in exactly one place.
