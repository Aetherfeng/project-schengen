# Running the initial 05A blind review

The unit of isolation is the remote model request. A trusted custodian runs a narrow courier on a clean machine. The model gets the fixed reviewer instruction, one neutral question and approved primary extracts. Its request has zero tools and zero conversation references. The host workspace, Git history, template messages, earlier requests and Codex memory have no input channel in the courier. Model pretraining and source-selection bias remain possible. The courier operator can see the packet and received report. Keep this role independent of the model authors.

## Prepare and approve the packet

1. Designate a packet preparer, a separate approving custodian and an external receipt holder in the ledger. Record the baseline commit, question scope, sources considered, any withheld source and reason, outside the packet. Have the custodian confirm absence of previous case exposure by the intended operator/reviewer and record conflicts. A compromised or leading packet requires a new round.
2. Use a clean source workspace and direct official texts. Inspect each extract against the named provision, language, date/version and surrounding qualifications. Provide enough context for competing readings. The signature attests to this manual screening. The schema alone cannot recognize a conclusion hidden in an otherwise valid text field.
3. Write UTF-8 JSON with exactly one `question` string and a nonempty `sources` array. Each source must have exactly six strings: `title`, `url` (official HTTPS permalink), `pinpoint`, `version` (include date and language), `text` and `sha256`. Hash the UTF-8 bytes of the decoded text, including actual line breaks. The courier checks hashes and never opens URLs. Approve the primary material for transmission to the designated API project.
4. Register the approving custodian’s Ed25519 public-key fingerprint in an independent dated record, before preparing a run. Retain the private key only in the custodian’s signing environment. Authenticate the trusted public key out of band. Supplying a key bundled by the model authors would defeat independent approval.
5. The custodian signs the exact packet file. With an existing Ed25519 signing key and OpenSSL 3, use `openssl pkeyutl -sign -rawin -inkey custodian-private.pem -in packet.json -out approval.sig`. Keep the packet and signature byte-for-byte intact during transfer.

## Dispatch and capture

Use a reviewed copy of the courier, Node 22+ and an exclusive run location outside the research checkout. Record the dispatch script’s Git blob ID, Node version, dedicated API project identifier and the authenticated public-key fingerprint. Provision the dedicated project credential through the operator’s secret store as `BLIND_OPENAI_API_KEY` and its project ID as `BLIND_OPENAI_PROJECT`. Use a clean, trusted runtime without injected Node flags, custom CA chains, debug logging or intercepting proxies. Keep credentials out of the ledger. A shared Codex session cannot substitute for this path.

Run the offline tests first. Then exercise the full route on a signed, non-case synthetic packet in the actual dedicated API project. Verify the endpoint, returned model, artifact chain and independent receipt on that rehearsal. Record its outcome before authorizing case dispatch. The live endpoint may reject the configured model for a particular project. Reconcile access first and retain the blocked state.

```text
node --test tools/institute/blind-review.test.mjs
node tools/institute/blind-review.mjs dispatch packet.json approval.sig trusted-public.pem new-run-directory
node tools/institute/blind-review.mjs verify new-run-directory trusted-public.pem
```

The production command uses a single HTTPS POST to the OpenAI Responses endpoint, rejects redirects, sets `store: false`, requests exactly `gpt-6.2-sol` and accepts the matching reported name or a date-suffixed snapshot of that name. A request failure reserves the directory for audit. Check its status before issuing a new round under a new ID. An incomplete run may contain a raw response. Keep it quarantined from the team and seal the failure record. Each attempt requires a ledger entry to expose repeat selection.

## Freeze before opening the comparison

1. The custodian compares the saved outbound request to the approved material, checks the raw service response and records response ID, model and timing. Run `verify` and sign the exact `receipt.json` bytes with the same registered custodian key. The command for the signing environment is `openssl pkeyutl -sign -rawin -inkey custodian-private.pem -in receipt.json -out receipt.sig`.
2. Deposit the signed receipt, full initial bundle and a dated receipt acknowledgement with an independent holder before comparison. Reference that acknowledgement, receipt digest and round ID in the ledger. Use a separate seal file outside the run directory. A local hash or unsigned copy does not establish time ordering. A third party controlling the host and the signing key could fabricate an entire run.
3. Run `node tools/institute/blind-review.mjs release new-run-directory trusted-public.pem receipt.sig` with the external seal. Check the printed digest against the independent holder’s copy. Open the comparison only after these checks. Retain dissent, source gaps and the original report verbatim. Store subsequent observations separately.
4. If more source material is essential, let 05A list its gaps in the initial report. After freezing that report, the custodian may authorize another neutral packet and separately labelled round. Record if the reviewer or preparer has been unblinded.

## Test boundary

The local tests use a temporary synthetic packet, a throwaway signing key, a sibling canary and a recording transport. They check exact model-visible fields, verify exclusive run creation and exercise input, model, transport, output and seal failures. They do not send a request to a model, audit the service or establish independence of past reviews. `store: false` configures response storage and gives no guarantee about service-level retention. Use the service’s approved data handling terms for the chosen project. [OpenAI Responses request reference](https://developers.openai.com/api/reference/resources/responses/methods/create)
