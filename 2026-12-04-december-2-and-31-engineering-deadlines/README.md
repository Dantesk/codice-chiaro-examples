# December 2 and 31: Engineering Deadlines

Track: **AI & security** · 2026-12-04 · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534931400718966784/)

## CI check for machine-readable marking (art. 50(2))

A dependency-free Python script that scans generated images for a C2PA manifest or an IPTC Digital Source Type for synthetic content in the XMP metadata. It exits with code 1 if any file is unmarked, so you can use it as a CI step. It only checks that a marker is present. It does not validate C2PA signatures or detect invisible watermarks; for that, use c2patool or your vendor's detector.

File: [`check_ai_marking.py`](./check_ai_marking.py)

## NIS notification deadline calculator (24h / 72h / 1 month)

A Python script that takes the time your team became aware of a significant incident and calculates three deadlines in the time zone you choose: the early warning (24 hours), the incident notification (72 hours) and the final report (one month after the notification). It is useful in an incident response runbook or during a tabletop exercise. Try it with: python3 nis_incident_deadlines.py --aware 2027-01-15T09:30 --tz Europe/Rome.

File: [`nis_incident_deadlines.py`](./nis_incident_deadlines.py)

## AI system inventory with Annex III screening

A YAML template for listing the AI systems you develop or use. For each one it records how art. 50(2) marking is applied and flags possible Annex III high-risk systems that the legal team should review before 2 December 2027. It is a technical inventory, not a legal classification. Keep it in the repository and review it whenever you add a system or model.

File: [`ai-system-inventory.yaml`](./ai-system-inventory.yaml)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
