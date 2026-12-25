# How AI was used in this repository

This project was built in pair-programming sessions with an AI assistant (Claude, Anthropic), working from the repository owner's goals; the commit history declares it with `Co-Authored-By` trailers.

**What the AI did:** designed and wrote the stdio server, the tools, the validator, the audit and rate limiting (0.1), and then, in 0.2, the Streamable HTTP transport, the OAuth 2.1 resource-server logic, the local demo authorization server, resources and prompts, the tests and the documents. It read the MCP specification pages (2026-07-28) for the HTTP and authorization rules and wrote down which pages it did and did not read (`docs/PROTOCOL.md`, section 7).

**What the owner did:** chose the project and scope (a least-privilege MCP server, then closing its documented identity risk R3), the constraints (zero cost, standard library only, public repository) and reviewed the results.

**How correctness is checked, independently of who wrote the code:** 144 tests, 53 of them over real HTTP against subprocesses; and, for the security controls, **mutation checks**: each of 19 defences was disabled in turn and the suite had to fail on the tests meant to catch it. The first pass surfaced one real hole in the tests (the second identity layer had no test of its own) and one mistake in the mutation script itself; both were fixed and the mutations re-run. The first CI run then failed on a bug my local runs had hidden (about 1 run in 20): the secret loader stripped whitespace bytes from a binary secret, so a randomly generated test secret that began or ended with one was silently altered. It is fixed, has a regression test that fails against the old loader, and the suite was then run 15 times and the demo 8 times without a failure.

**What was not independently checked:** interoperability with a third-party MCP client or SDK (only the repository's own HTTP client was used), the 2025-era HTTP behaviour against the 2025 spec pages, and anything that depends on a real identity provider. These limits are stated in the README and in the risk matrix.
