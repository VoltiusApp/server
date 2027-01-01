# Security policy

## Supported versions

Fixes land on `main` and in the `latest` Docker image built from it. The `stable` image gets them with the next release. If you self-host, please check that you run the newest version before you report something.

## Reporting a vulnerability

Please don't open a public issue, pull request or discussion for a security problem. Email [contact@voltius.app](mailto:contact@voltius.app) instead.

A useful report includes:

- the part that is affected (auth, sync, teams, shared terminals, admin API, billing) and the commit or image tag
- whether it needs a self-hosted setup or also hits the hosted service
- steps to reproduce it, or a proof of concept
- what an attacker could do with it

If you are not sure whether something counts as a security problem, email anyway.

## After you report

Voltius is maintained in spare time, so there is no fixed response time. You'll get a reply once the report has been looked at, and you'll hear back when a fix is ready. Please keep the details to yourself until a fixed version is out. If you'd like to be named in the release notes, say so in your report.

## Other repositories

This policy covers the server code in this repository. Problems in the apps go to [VoltiusApp/voltius](https://github.com/VoltiusApp/voltius) and problems in plugins to [VoltiusApp/marketplace](https://github.com/VoltiusApp/marketplace), both through the same address.
