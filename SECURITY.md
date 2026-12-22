# Security policy

## Reporting a problem

Please report vulnerabilities privately: on GitHub, open the **Security** tab and choose **Report a vulnerability**. Do not open a public issue for them.

Useful to include: the version (`clusterproof --version`), what you did, what happened, and what you expected.

ClusterProof is young and maintained in spare time. Only the newest version gets fixes.

## What counts

ClusterProof runs with your cluster credentials, so these matter most:

- it creates, changes, reads or deletes anything beyond the list in [docs/threat-model.md](docs/threat-model.md);
- it reports *proven* for a control that did not work;
- text from a cluster or a report file changes what the report appears to say, or runs something.

A wrong *failed* or *inconclusive* is an ordinary bug: please open a normal issue.
