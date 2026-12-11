# December 2 and 31: engineering deadlines

Track: **AI & security** · 2026-12-04 · [Read the article](https://dantesk.github.io/codice-chiaro/en/p/2-e-31-dicembre-scadenze-di-ingegneria/) · [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:share:7534931400718966784/) · [Instagram post](https://www.instagram.com/p/Dg0RYDKDCV6/)

## CI check for machine-readable marking (art. 50(2))

Dependency-free Python script that scans generated images and checks for either a C2PA manifest or the IPTC Digital Source Type for synthetic content. The C2PA manifest is recognized by the signature of the manifest store's JUMBF description box, and XMP packets are ignored, so a leftover dcterms:provenance reference after the manifest has been stripped does not count. The IPTC type is searched for only inside the XMP packet, so a file with only a C2PA manifest does not pass '--require iptc'. It exits with code 1 if a file is not marked, cannot be read, or was skipped for being too large (unless --allow-skip is set), and with code 2 if no file was actually verified (all skipped or unreadable), so it can be used as a CI step. It only checks that markers are present: it does not validate C2PA signatures or detect invisible watermarks, which require c2patool or the vendor's detector.

File: [`check_ai_marking.py`](./check_ai_marking.py)

## NIS incident notification deadline calculator (24h / 72h / 1 month)

Python script (3.9 or later; no dependencies on Linux and macOS, while Windows needs pip install tzdata). Given the time the team became aware of a significant incident, it calculates the deadlines for the early warning (24 hours), the incident notification (72 hours) and the final report (one month after the notification) in the time zone you choose. The 24h and 72h deadlines are calculated in UTC, so they stay correct when the interval crosses a daylight saving time change. Try it with: python3 nis_incident_deadlines.py --aware 2027-01-15T09:30 --tz Europe/Rome.

File: [`nis_incident_deadlines.py`](./nis_incident_deadlines.py)

## AI system inventory with Annex III screening

YAML template for listing the AI systems you develop or use, recording how art. 50(2) marking is applied, and flagging possible Annex III high-risk systems for legal review before 2 December 2027. The art. 50(2) marking obligation lies with the provider. The deployer examples are finished third-party products (a SaaS chatbot and an HR pre-screening product). If you built a system on a third-party model and put it into service under your own name, you are probably the provider (art. 3(3)), and marking is your responsibility. The art. 111(4) transitional period covers only systems placed on the market before 2 August 2026, so check with legal for in-house systems that are only put into service. This is an engineering inventory, not a legal classification: keep it in the repository and review it whenever you add a new system or model.

File: [`ai-system-inventory.yaml`](./ai-system-inventory.yaml)

> **Educational example.** It is here to explain a concept, not to be copied into production: read it, adapt it to your
> environment and test it in an isolated setup. Provided "as is", without warranties (MIT). Defensive use only: never use
> it against systems you do not own or are not authorized to test.
