# Security Policy

## Reporting a Vulnerability

Report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/GhostofGoes/ICCP/security/advisories/new). Do not report them in a public issue.

Include the version or commit, your operating system, and the steps to reproduce the problem. If a network message causes the problem, attach the bytes of the message. Do not include captures from real systems.

We will try to reproduce the problem and tell you the result. We will keep you informed about the fix. The advisory gives credit to you. If you do not want credit, tell us in the report.

## Scope

A defect that a remote peer can cause is a vulnerability. Examples are a panic, memory corruption, memory use without a limit, and a loop that does not end.

ICCP without TLS has no encryption and no strong authentication. That is a property of the protocol, not a vulnerability in this project.

The first purpose of this project is emulation and security research. It is not certified, and it is not tested for the operation of real control systems.

## Supported Versions

There is no release yet. After the first release, only the latest release gets security fixes.
