# Results

Results are owner-submitted records, not certifications.

Each run has a record named `YYYY-MM-DD-<issuer-label>.md` and a paired
`YYYY-MM-DD-<issuer-label>.txt` containing the raw checker output byte for byte.
Keep earlier records when adding a later run. Never include secrets or private
filesystem paths. Identify private source commits as private without linking them.

## Record template

Use these metadata lines exactly, with the run's values. The repository builder
reads them and the paired raw output's SUMMARY to generate the top-level table.
The record must repeat that SUMMARY exactly.

```text
# <Issuer label> live result — <date>

Date: YYYY-MM-DD
Issuer: https://issuer.example
Server version: <version reported by the issuer>

SUMMARY PASS=<n> FAIL=<n> NOT RUN=<n> TOTAL=<n>
```

Include:

- The version endpoint and its exact response, deployed source commit (and whether
  its repository is private), checker revision and location.
- Who ran the checker, the credential kind, mandate clause and duration, without
  credentials or private identifiers.
- A relative link to the paired raw output, and a table of every scenario id,
  PASS / FAIL / NOT RUN, and the reason. Preserve failures and skipped cases.
- What PASS means in that run, its trust anchor, and its limits: issuer count,
  clause count, exercised ids, and whether concurrency or outages were tested.
  A result is not an audit or a claim of production readiness.
- NOT RUN reasons grouped by cases unreachable from outside and optional
  owner-state runs, with any other groups needed for that run.
- Rerun instructions linking to the checker README, including the required fresh
  mandate and owner state. Explain earlier failed attempts briefly when relevant.

See the [2026-12-02 Cloud record](2026-12-02-cloud.md) for a filled record.
