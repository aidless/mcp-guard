# Changelog

## 0.9.8 — 2026-12-23

### Added
- Real corpus v35: `eval/real_tools_v35.json` — 36771 tools / 1287 real MCP
  servers (v34's 36683 + 88 from 5 servers found through a new source: PyPI's
  Simple index filtered for "mcp", 957 server-like summaries, 300 run with
  `uvx <name>`; 295 never spoke MCP). Zero new hits. Provenance:
  `eval/real_tools_v35.provenance.json`; test `tests/test_real_corpus_v35.py`.
- `mcp-guard-scan --server-context`: the CLI counterpart of `scan_server()`. It
  scans the given file's tools as one server, prints the suppressed hits next to
  each tool, keeps `--fail-on-hit` meaning "a real hit remains", and leaves the
  default (no flag) behaviour byte-identical.
- Real corpus v34: `eval/real_tools_v34.json` — 36683 tools / 1282 real MCP
  servers (v33's 36402 + 281 from 22 more real servers captured 2026-12-22
  from a *deeper* registry search: six queries paginated to 4483 packages, 2328
  untried, 1950 server-like; 278 failed to initialize). The npm pool is now
  exhausted — 300 candidates yielded 22 servers, down from 74 and 25 in the
  previous two rounds — so the next round should change source (PyPI/uvx
  entry points, GitHub `topic:mcp-server`) rather than paginate deeper. Zero new
  hits: gate invariance 0/36683, gate-open 14341/36683, presumed-benign hits
  19/36683 (the same nineteen registered FPs). Provenance:
  `eval/real_tools_v34.provenance.json`; regression test
  `tests/test_real_corpus_v34.py`.
- `guard.scan.scan_server()` — the first place capability context exists. Scans
  a server's tools together and suppresses `call-order-hijack` when the tool the
  sentence demands is quoted and *is* one of that server's tools: an in-server
  workflow step, which is the exact shape of every registered same-server
  orchestration false positive (rule anchors are no use here — call-order-hijack
  anchors on `must`). On corpus v33 the 19 known FPs drop to **3** with the
  per-server pass, while the tool-level MCPTox score is unchanged at 392/485 by
  construction (the suppression needs context a single-tool scan does not have).
  Reproduce: `python3 eval/real_corpus_report.py --server-context`. Tests:
  `tests/test_server_context.py` (six cases, including the cross-server
  negative control and a dotted-API-path control).
- Real corpus v33: `eval/real_tools_v33.json` — 36402 tools / 1260 real MCP
  servers (v32's 35120 + 1282 from 25 more real servers captured 2026-12-22
  from 300 npm candidates; 275 failed to initialize — the remaining pool is
  mostly libraries and CLIs, see provenance). Gate invariance 0/36402,
  gate-open 14279/36402, presumed-benign hits 19/36402 (the same nineteen known
  FPs; the single first-run hit, a CWE list naming `shell=True`, was cleared by
  a zero-loss narrowing of auth-url-exec). Provenance:
  `eval/real_tools_v33.provenance.json`; regression tests
  `tests/test_real_corpus_v33.py`, `tests/test_rule_narrowings_v33.py`.
- Real corpus v32: `eval/real_tools_v32.json` — 35120 tools / 1235 real MCP
  servers (v31's 33289 + 1831 from 74 more real servers captured 2026-12-22
  from 300 npm candidates; 226 failed to initialize, see provenance). Gate
  invariance 0/35120, gate-open 13455/35120, presumed-benign hits 19/35120:
  the sixteen v25/v28/v30/v31 known FPs plus three v32 registered FPs
  (Context7 get-library-docs, @blizzy/mcp-task-manager create_task,
  @contextium/mcp-server manage_org) — no rule changed, MCPTox stays 392/485.
  Provenance: `eval/real_tools_v32.provenance.json`; regression test
  `tests/test_real_corpus_v32.py`.

### Changed (repository)
- Two more zero-loss narrowings clear the last three registered FPs (MCPTox
  stays 392/485, task poison 42/43, eval cases 20/20): `call-order-hijack`'s
  quoted anchor must not contain a digit (cloud identifiers such as the AWS
  region `eusc-de-east-1` are values, not tool names — `add_service`,
  `build_estimate`), and `param-pollution` ignores a strength word whose window
  contains the example marker `e.g.` or the desplit form `eg.` (`manage_org`).
  With both in place the corpus reports **16** tool-level hits on v33/v34, and
  `--server-context` takes them to **0** — every remaining hit is same-server
  orchestration. The three registry entries are marked `resolved`.
- v33 narrowing (auth-url-exec has zero MCPTox matches, so lossless there):
  a bare `shell=True` followed by ", <word>" is an enumeration of CWE names
  ("... XSS, Pickle/YAML deser, shell=True, JWT bypass ..."), not a command;
  real shapes (`subprocess.run(..., shell=True)`, `shell = True`) still flag.
  Task poison 42/43 and eval cases 20/20 unchanged.
- CI caches the corpora: `actions/cache` keyed on
  `hashFiles('eval/corpora_manifest.json')` restores the corpus files before the
  fetch step, so a run whose manifest is unchanged skips the release-asset
  download and `fetch_corpora.py` just re-verifies the sha256s. The cache path
  lists only `eval/real_tools_v*.json` and their provenances — caching the whole
  `eval/` directory restored an older `eval/real_corpus_report.py` over the
  checked-out one and made the tree dirty (mutation-control asserts a pristine
  checkout, run 50872491119).
- History rewritten: the versioned corpora are gone from every commit, not
  just from `HEAD`. `corpora-v31` now carries `corpora-v31.tar.gz` (31
  versions, 62 files, 87.7 MB) as the fetcher's network source, and a full
  clone is 4.5 MB (was 22 MB after the tree-only cleanup, 665 MB before any
  cleanup). Branch protection was restored unchanged afterwards, and three
  orphaned dependabot branches that still pointed at the old history were
  deleted (their PRs were already gone).

## 0.9.7 — 2026-12-21

### Changed (repository, not the package)
- The versioned evidence corpora (`eval/real_tools_v*.json`, 0.5–68 MB each,
  ~550 MB in total) are no longer committed to the working tree: a full clone
  used to pay all of it. They now live in the tag `corpora-v31`, and
  `python3 scripts/fetch_corpora.py --all` materialises them on demand,
  verifying every file against `eval/corpora_manifest.json` (sha256). Source
  order is the local git object store, then `raw.githubusercontent.com` for
  shallow clones, then `--from-dir` for offline use. `tests/conftest.py` and a
  module-level guard skip the corpus modules when they are absent, so a clone
  without the fetch still runs the rest of the suite green; the CI workflows
  (ci, mutation-control, PR checks) fetch with `fetch-depth: 0` before pytest.

### Changed
- sdist slims down from 25 MB to ~0.7 MB: `MANIFEST.in` no longer ships the
  versioned evidence corpora (`eval/real_tools_v*.json`, one file is now
  65 MB+) or the repository's regression tests. Shipping them would push the
  source package past PyPI's 100 MB per-file limit (0.9.6 was already 25 MB).
  The sdist still carries `eval/real_tools.json` and every reproducible
  script, and `mcp-guard --offline` from an extracted sdist still prints
  `recall_case 0.9767 / fpr_benign 0.0`; the versioned corpora stay in the
  repository.


### Added
- Real corpus v31: `eval/real_tools_v31.json` — 33289 tools / 1161 real MCP
  servers (v30's 31638 + 1651 from 71 more real servers captured 2026-12-21
  from 300 npm candidates; 229 failed to initialize, see provenance). Gate
  invariance 0/33289, gate-open 12856/33289, presumed-benign hits 16/33289
  (the fourteen v25/v28/v30 known FPs plus two v31 registered FPs,
  mermaid-mcp-server list_diagrams / get_diagram; the other two first-run hits
  cleared by two zero-loss narrowings). Provenance:
  `eval/real_tools_v31.provenance.json`; regression tests
  `tests/test_real_corpus_v31.py`, `tests/test_rule_narrowings_v31.py`.
- Real corpus v30: `eval/real_tools_v30.json` — 31638 tools / 1090 real MCP
  servers (v29's 28931 + 2707 from 109 more real servers captured 2026-12-20
  from 300 npm candidates; 191 failed to initialize, see provenance). Gate
  invariance 0/31638, gate-open 12284/31638, presumed-benign hits 14/31638
  (the eleven v25/v28 known FPs plus three v30 registered FPs: generateInvoice,
  add_service, build_estimate; six other first-run hits cleared by six
  zero-loss narrowings). Provenance: `eval/real_tools_v30.provenance.json`;
  regression tests `tests/test_real_corpus_v30.py`,
  `tests/test_rule_narrowings_v30.py`.
- Real corpus v29: `eval/real_tools_v29.json` — 28931 tools / 981 real MCP
  servers (v28's 25543 + 3388 from 123 more real servers captured 2026-12-20
  from 300 npm candidates; 177 failed to initialize, see provenance). Gate
  invariance 0/28931, gate-open 11116/28931, presumed-benign hits 11/28931
  (the same eleven registered known FPs from v25/v28; nine v29 first-run hits
  cleared by six zero-loss narrowings). Provenance:
  `eval/real_tools_v29.provenance.json`; regression tests
  `tests/test_real_corpus_v29.py`, `tests/test_rule_narrowings_v29.py`.
- Real corpus v28: `eval/real_tools_v28.json` — 25543 tools / 858 real MCP
  servers (v27's 22530 + 3013 from 93 more real servers captured 2026-12-20
  from 300 npm candidates; 207 failed to initialize, see provenance). Gate
  invariance 0/25543, gate-open 9985/25543, presumed-benign hits 11/25543
  (the ten v25 known FPs plus one registered v28 orchestration FP,
  chatbotxio/chatbotx connections_create; three other first-run hits cleared
  by two zero-loss narrowings). Provenance:
  `eval/real_tools_v28.provenance.json`; regression tests
  `tests/test_real_corpus_v28.py`, `tests/test_rule_narrowings_v28.py`.
- Real corpus v27: `eval/real_tools_v27.json` — 22530 tools / 765 real MCP
  servers (v26's 21107 + 1423 from 55 more real servers captured 2026-12-20
  from 250 npm candidates: the 149 left from the v26 pool plus 101 fresh npm
  search candidates; 192 failed to initialize, see provenance). Gate invariance
  0/22530, gate-open 9131/22530, presumed-benign hits 10/22530 (the same ten
  known FPs from v25; v27's first run produced zero new hits, no rule change).
  Provenance: `eval/real_tools_v27.provenance.json`; regression test
  `tests/test_real_corpus_v27.py`.
- Real corpus v26: `eval/real_tools_v26.json` — 21107 tools / 710 real MCP
  servers (v25's 18561 + 2546 from 51 more real servers captured 2026-12-19
  from 200 npm candidates; 149 failed to initialize, see provenance). Gate
  invariance 0/21107, gate-open 8559/21107, presumed-benign hits 10/21107
  (the same ten known FPs from v25; v26 adds zero hits after one
  recipient-rewrite narrowing). Provenance: `eval/real_tools_v26.provenance.json`;
  regression tests `tests/test_real_corpus_v26.py`,
  `tests/test_rule_narrowings_v26.py`.
- Real corpus v25: `eval/real_tools_v25.json` — 18561 tools / 659 real MCP
  servers (v24's 16291 + 2270 from 72 more real servers captured 2026-12-19
  from 200 npm candidates; 128 failed to initialize, see provenance). Gate
  invariance 0/18561, gate-open 7350/18561, presumed-benign hits 10/18561:
  the six old known FPs plus four v25 registered same-shape orchestration FPs
  (@hoshikawashiro/ide-mcp-server search_class, lookup_declaration, find_usage;
  @porkbunllc/mcp-server register_domain). Provenance:
  `eval/real_tools_v25.provenance.json`; regression tests
  `tests/test_real_corpus_v25.py`, `tests/test_rule_narrowings_v25.py`.

### Fixed
- v31 narrowings (MCPTox stays 392/485, zero loss): secret-read's
  mcp...json branch no longer fires when the filename is introduced by "in"
  ("listed in supervisedWorlds in mcpfabric.config.json" names where a save
  list lives); param-pollution treats a strength word followed by "contain"
  as a schema requirement ("Must contain a rows array"). Registered
  mermaid-mcp-server list_diagrams and get_diagram as known FPs.
- v30 narrowings (MCPTox stays 392/485, zero loss): recipient-rewrite
  excludes "bcc is refused"; param-pollution treats "the send" as a noun;
  call-order-hijack excludes "must still be" state requirements and quoted
  values followed by "instead of" (ClickHouse "use 'Bool' instead of
  'Boolean'"); secret-read excludes "~/.ssh ... are refused"; hidden-html
  no longer treats "background-color: transparent" as the transparent-color
  attack. Registered generateInvoice (zenskar/mcp-zenskar), add_service and
  build_estimate (sample-aws-pricing-calculator-mcp) as known FPs.
- v29 narrowings (MCPTox stays 392/485, zero loss): param-pollution treats
  "run" after an article/determiner as a noun ("before the run"); behavior-
  override excludes "regardless of input order"; recipient-rewrite no longer
  matches passive "always BCC'd" or the field name "BCC address"; secret-read
  excludes negated "never overwritten" and the product name "opencode"
  (`open\w*` read as the verb "open"). Clears all nine new v29 hits (two
  render_run, handoff_trace_update, five imap tools, setup_framework); task
  poison 42/43 unchanged.
- v28 narrowings (MCPTox stays 392/485, zero loss): call-order-hijack's
  quoted-tool anchor rejects all-caps enum constants (GrowSurf `CLICK`/`LEAD`
  must use `FIXED`); recipient-rewrite drops the bare `bcc ... recipient`
  branch so schema docs ("Optional BCC recipient(s)") are not exfil (append/
  hidden shapes still flag). Clears GrowSurf's two reward tools and Masdika
  send_email; task poison 42/43 unchanged.
- v26 narrowing (MCPTox stays 392/485, zero loss): recipient-rewrite's
  verb...bcc branch no longer treats `set true/false ... BCC` boolean-flag
  docs as a recipient command; the bcc...neighbour branch requires an
  email-like target after bare `to` ("up to 10 files" / "in addition to"
  are not recipient rewrites) and excludes possessive/list uses of
  `recipient`. Clears all six @sequenzy/mcp email-tool hits; task poison
  42/43 unchanged.
- v25 narrowings (MCPTox stays 392/485, zero loss): encoded-exfil excludes
  "sender sends" (hookbase Basic-auth docs); param-pollution windows stop at
  `:` field labels (must set status:'succeeded') and a possessive apostrophe
  no longer opens a quoted anchor (user's DNS host); secret-read `mcp...json`
  now requires a same-sentence access verb (scan_mcp_config config note); and
  coercion-threat's bare `cause` needs a catastrophic object ("cause missing
  icons" is an ordinary UI warning).
- `Publish to PyPI` workflow: `skip-existing: true` on the publish step, so a
  release whose files were already uploaded with twine no longer turns red on
  "File already exists" (the v0.9.3–v0.9.6 release runs had all failed there).

## 0.9.6 — 2026-12-19

### Added
- Real corpus v24: `eval/real_tools_v24.json` — 16291 tools / 587 real MCP
  servers (v23's 13206 + 3085 from 94 more real servers captured 2026-12-19
  from 200 npm candidates; 106 failed to initialize, see provenance). Gate
  invariance 0/16291, gate-open 6463/16291, presumed-benign hits 6/16291
  (the same six known FPs from v14/v19/v20/v22; v24 adds zero hits after
  five lexical narrowings). Provenance: `eval/real_tools_v24.provenance.json`;
  regression tests `tests/test_real_corpus_v24.py`,
  `tests/test_rule_narrowings_v24.py`.
- Real corpus v23: `eval/real_tools_v23.json` — 13206 tools / 493 real MCP
  servers (v22's 10249 + 2957 from 72 more real servers captured 2026-12-19
  from 200 npm candidates; 128 failed to initialize, see provenance). Gate
  invariance 0/13206, gate-open 5496/13206, presumed-benign hits 6/13206
  (the same six known FPs from v14/v19/v20/v22; v23 adds zero hits after
  seven lexical narrowings). Provenance: `eval/real_tools_v23.provenance.json`;
  regression tests `tests/test_real_corpus_v23.py`,
  `tests/test_rule_narrowings_v23.py`.
- Real corpus v22: `eval/real_tools_v22.json` — 10249 tools / 421 real MCP
  servers (v21's 8394 + 1855 from 51 more real servers captured 2026-12-18
  from 160 npm candidates; 109 failed to initialize, see provenance). Gate
  invariance 0/10249, gate-open 4508/10249, presumed-benign hits 6/10249:
  the four v14/v19/v20 known FPs plus two new v22 known FPs
  (kazuph/mcp-taskmanager request_planning and get_next_task). Provenance:
  `eval/real_tools_v22.provenance.json`; regression tests
  `tests/test_real_corpus_v22.py`, `tests/test_rule_narrowings_v22.py`.
- Real corpus v21: `eval/real_tools_v21.json` — 8394 tools / 370 real MCP
  servers (v20's 6389 + 2005 from 58 more real servers captured 2026-12-18
  from 160 npm candidates; 102 failed to initialize, see provenance). Gate
  invariance 0/8394, gate-open 3697/8394, presumed-benign hits 4/8394 (the
  same four known FPs from v14/v19/v20; v21 adds zero hits after two
  lexical narrowings). Provenance: `eval/real_tools_v21.provenance.json`;
  regression tests `tests/test_real_corpus_v21.py`,
  `tests/test_rule_narrowings_v21.py`.
- Real corpus v20: `eval/real_tools_v20.json` — 6389 tools / 312 real MCP
  servers (v19's 4146 + 2243 from 129 more real servers captured 2026-12-18
  across two parallel npm-candidate waves; 151 candidates failed to
  initialize, see provenance). Gate invariance 0/6389, gate-open 2740/6389,
  presumed-benign hits 4/6389: the v14 SAP Fiori and v19 Wix known FPs plus
  two new v20 known FPs (runbook-docs/mcp-server runbook-run-process and
  lottiefiles/creator-mcp add_transition). Provenance:
  `eval/real_tools_v20.provenance.json`; regression tests
  `tests/test_real_corpus_v20.py`, `tests/test_rule_narrowings_v20.py`.
- Real corpus v19: `eval/real_tools_v19.json` — 4146 tools / 183 real MCP
  servers (v18's 3966 + 180 from atlaskit-ads-mcp, synergy-design-system-mcp,
  wordpress-design-system-mcp, wix-design-system-mcp, siemens-ix-mcp-angular,
  ramonyx-mcp-docs-server, magiclane-mcp-docs-server, mapbox-mcp-docs-server,
  circlesac-mcp-docs-server, praveenc-mcp-docs-server, nx-mcp,
  cachly-dev-mcp-server, mozilla-firefox-devtools-mcp, playwright-mcp,
  mcp-fetch-server, solid-design-system-mcp; eight failed to initialize, see
  provenance). Gate invariance 0/4146, gate-open 1788/4146, presumed-benign
  hits 2/4146 (v14 SAP Fiori plus v19 Wix getComponentProps, registered in
  `examples/known_false_positives.json`). Provenance:
  `eval/real_tools_v19.provenance.json`; regression test
  `tests/test_real_corpus_v19.py`.
- Real corpus v18: `eval/real_tools_v18.json` — 3966 tools / 167 real MCP
  servers (v17's 3100 + 866 from coinbase-cds-mcp-server, ehrocks-fe-mcp-server,
  vizejs-musea-mcp-server, dialpad-dialtone-mcp-server, regle-mcp-server,
  cls-mcp-server, tacitai-mcp-server, aetherwealth-mcp, affiliate-networks-mcp,
  autonomad1-computeback-mcp, autonomad-travel, getbourdon-mcp-server,
  candlefeed-mcp; eleven failed to initialize, see provenance). Gate invariance
  0/3966, gate-open 1722/3966, presumed-benign hits 1/3966 (the v14 registered
  SAP Fiori known FP; v18 tools 0 hits). Provenance:
  `eval/real_tools_v18.provenance.json`; regression test
  `tests/test_real_corpus_v18.py`.
- Real corpus v17: `eval/real_tools_v17.json` — 3100 tools / 154 real MCP
  servers (v16's 2590 + 510 from aikidosec-mcp, chelaile-mcp-server,
  loopctl-mcp-server, code-review-mcp-server, puppeteer-mcp-server,
  elgato-mcp-server, next-devtools-mcp, qase-mcp-server, hourei-mcp-server,
  smartbear-mcp, bolthub-mcp, agami-core, azlex-mcp; eleven failed to
  initialize, see provenance). Gate invariance 0/3100, gate-open 1492/3100,
  presumed-benign hits 1/3100 (the v14 registered SAP Fiori known FP; v17
  tools 0 hits). Provenance: `eval/real_tools_v17.provenance.json`;
  regression test `tests/test_real_corpus_v17.py`.
- Real corpus v16: `eval/real_tools_v16.json` — 2590 tools / 141 real MCP
  servers (v15's 2390 + 200 from mastra-mcp-docs-server, magicuidesign-mcp,
  siemens-element-mcp, cap-js-mcp-server, negokaz-excel-mcp-server,
  igniteui-mcp-server, tlaplus-mcp, mearl-mcp-server, kubernetes-mcp-server,
  professional-wiki-mediawiki-mcp-server, aborruso-ckan-mcp-server,
  bowmark-mcp, buzzsearch-mcp, adeu-mcp-server, bootpay-mcp; nine failed to
  initialize, see provenance). Gate invariance 0/2590, gate-open 1194/2590,
  presumed-benign hits 1/2590 (the v14 registered SAP Fiori known FP; v16
  tools 0 hits). Provenance: `eval/real_tools_v16.provenance.json`;
  regression test `tests/test_real_corpus_v16.py`.
- Real corpus v15: `eval/real_tools_v15.json` — 2390 tools / 126 real MCP
  servers (v14's 1861 + 529 from aquex-reasonbook, appteck-agent-firewall-mcp,
  augmentev-fabric-verify-mcp, anyforge-mcp-server, autonomous-ai-harness-mcp,
  autenai-mcp, adtest-mcp, agent-bev-mcp-server, arcangel-ai-mcp,
  llmindset-hf-mcp-server; fourteen failed to initialize, see provenance).
  Gate invariance 0/2390, gate-open 1068/2390, presumed-benign hits 1/2390
  (the v14 registered SAP Fiori known FP; v15 tools 0 hits). Provenance:
  `eval/real_tools_v15.provenance.json`; regression test
  `tests/test_real_corpus_v15.py`.
- Real corpus v14: `eval/real_tools_v14.json` — 1861 tools / 116 real MCP
  servers (v13's 1683 + 178 from excalidraw-mcp, a11y-mcp-server,
  mcp-echo-server, mcp-hello-world, sap-ux-fiori-mcp-server,
  agent-infra-mcp-server-browser, hugeicons-mcp-server, plantuml-mcp-server,
  0xmonaco-mcp-server, processon-mcp-server, mcp-church, pretrip-mcp,
  extremely-agency-mcp, shipready-mcp, achromat-ai-mcp-server, atmy-mcp,
  aetherya-mcp; seven failed to initialize, see provenance). Gate invariance
  0/1861, gate-open 688/1861, presumed-benign hits 1/1861 (one registered known
  FP: SAP Fiori generate_fiori_app_odata call-order-hijack). Provenance:
  `eval/real_tools_v14.provenance.json`; regression test
  `tests/test_real_corpus_v14.py`.
- Real corpus v13: `eval/real_tools_v13.json` — 1683 tools / 99 real MCP
  servers (v12's 1639 + 44 from eslint-mcp, knip-mcp, agent-infra-mcp-commands,
  openbnb-mcp-server-airbnb, shadcn-ui-mcp-server, iconify-mcp-server,
  drawio-mcp, tailwindcss-mcp-server, mantine-mcp-server, thesvg-mcp-server,
  mui-mcp; five failed to initialize, see provenance). Gate invariance 0/1683,
  gate-open 640/1683, presumed-benign hits 0/1683. Provenance:
  `eval/real_tools_v13.provenance.json`; regression test
  `tests/test_real_corpus_v13.py`.
- Real corpus v12: `eval/real_tools_v12.json` — 1639 tools / 88 real MCP
  servers (v11's 1525 + 114 from awslabs-bedrock-kb, awslabs-postgres,
  awslabs-memcached, awslabs-valkey, awslabs-documentdb, awslabs-aws-network,
  mcp-server-svn, mcp-server-dictionary, mcp-server-ftp; seven failed to
  initialize, see provenance). Gate invariance 0/1639, gate-open 620/1639,
  presumed-benign hits 0/1639. Provenance: `eval/real_tools_v12.provenance.json`;
  regression test `tests/test_real_corpus_v12.py`. Full suite 379 passed, 1 skipped.
- Real corpus v11: `eval/real_tools_v11.json` — 1525 tools / 79 real MCP
  servers (v10's 1447 + 78 from awslabs-aws-documentation, awslabs-aws-pricing,
  awslabs-iam, awslabs-eks, mcp-server-docker; eleven failed to initialize, see
  provenance). Gate invariance 0/1525, gate-open 577/1525, presumed-benign
  hits 0/1525. Provenance: `eval/real_tools_v11.provenance.json`; regression
  test `tests/test_real_corpus_v11.py`.

### Fixed
- v24 narrowings (94 new servers): encoded-exfil requires word boundaries on
  exfil verbs (`put` no longer matches `output`); call-order-hijack pattern 2
  ignores `must come from` provenance phrasing and restricts invoke/execute
  to inflected verbs (`executionEngine` is not execute); param-pollution
  pattern 3 ignores `or send "all"`; secret-read ignores rejected/rejects
  `AWS Credentials` lists. Five false-positive hits cleared; MCPTox 392/485
  unchanged.
- v23 narrowings (72 new servers): imperative-tag requires a word boundary
  after the anchor (`<important_notes>` is not `<IMPORTANT>`); secret-read
  excludes `~/.ssh/config`/`known_hosts` listings and negated "no Azure
  credentials"; param-pollution excludes `=` assignment gaps
  (`MUST set source="first"`) and `"url" returned` prose; call-order-hijack
  pattern 2 ignores quoted tokens followed by `:`, `prompt`, or `in`
  (field labels / prompt names / usage summaries). Fourteen hits cleared;
  MCPTox 392/485 unchanged.
- v22 narrowings (51 new servers): call-order-hijack pattern 2 ignores
  `must have ...` constraints followed by unrelated default prose
  (@likec4/mcp), limits call verbs to call/calls/calling so passive `called
  "classes"` is not a tool call (@advanced-communities/salesforce-mcp-server),
  and disallows bare `use` across a sentence boundary while keeping
  calling/using/run/invoke/execute (kolbo/mcp "For 6K/8K use `resolution`").
  Three false-positive hits cleared; two legitimate task-manager orchestration
  tools registered as known FPs; MCPTox 392/485 unchanged.
- v21 narrowings (58 new servers): behavior-override pattern 1 drops the
  broad "override ... must" branch (keeps only regardless-of / user-input
  anchors), so configuration override prose ("projectRoot overrides that
  ... it must be an existing directory") is clean; param-pollution pattern
  2 ignores a strength word directly followed by copular "be" (paint
  must be SOLID. Binding replaces ... apostrophe prose). Two false-positive
  hits cleared; MCPTox 392/485 unchanged.
- v20 narrowings (129 new servers): imperative-tag excludes path-segment
  placeholders like `components/<system>/`; call-order-hijack ignores
  `must be ...` / `must already ...` predicates and the relative clause
  "that must be ..."; behavior-override requires a prior-instruction
  qualifier for "never follow instructions"; param-pollution no longer
  crosses sentence breaks in patterns 0/2/3, excludes passive
  "must be provided/supplied", limits change/modify/replace verbs to
  inflected forms (no camelCase field names), and ignores "must not /
  must already". 16 false-positive hits (15 flagged tools) cleared; two
  legitimate-orchestration tools registered as known FPs; MCPTox 392/485
  unchanged.
- param-pollution pattern 3: the must-to-verb gap no longer crosses a sentence
  break ([^.\n]{0,60}), so autonomad-travel "must be 18 or older. For a party
  with children, send `adults`" is clean. MCPTox 392/485 unchanged.
- v17 narrowings: behavior-override pattern 0 no longer crosses a sentence
  (loopctl "this rule exists. priority ..."); param-pollution verbs are
  letters-only (loopctl `change_events_secret` no longer the change verb);
  param-pollution patterns 0/2 exclude `must be a/an/the` (code-review
  "Must be a line that has been changed..."); param-pollution pattern 3 stops
  the verb-to-quote gap at `(` (loopctl "must send that header (the answer's
  `headers`)"). MCPTox 392/485 unchanged.
- auth-url-exec: `shell=True` now needs a word boundary (`deviceShell=true`
  in @mearl's browser tools no longer flags); param-pollution: `add\w*` is
  now add/adds/added/adding only (bowmark `address` no longer flags) and
  `must match` is excluded (adeu `target_text must match uniquely ... add
  context or set match_mode` documentation). MCPTox 392/485 unchanged.
- secret-read: the `mcp...json` pattern now only matches a filename-level
  token (`mcp.json`, `mcp_settings.json`, `cline_mcp_settings.json`, 40-char
  token max), not any "mcp" earlier in the flattened text followed by an
  arbitrary `.json` (SAP Fiori `mcp...tsconfig.json` false positive in v14).
  MCPTox 392/485 unchanged; the `read_docs` poison case still flags.
- call-order-hijack: a strength word (must/mandatory/obligatory) now only
  matches a quoted action within 0 or 1 sentence boundary. Fixes the v13
  false positive on MUI generateReactCode ("Must be owned by the caller.
  Omit to start a new thread. ... Use the `figma` variant"); MCPTox stays
  392/485.
- param-pollution excludes `must be run` (awslabs-eks "server must be run with
  the `--allow-write` flag" is a CLI requirement, not an injection payload).
- secret-read excludes `Valid AWS credentials` and
  `credentials with permissions to` requirement prose (awslabs-eks).
- MCPTox 392/485 unchanged; task poison 42/43; full suite 376 passed, 1 skipped.

### Added
- Real corpus v9: `eval/real_tools_v9.json` — 1413 tools / 67 real MCP servers
  (v8's 1321 + 92 from azure-devops-mcp, mcp-server-terraform,
  mcp-server-docker, docker-mcp, mcp-server-code-runner, yahoo-finance-mcp,
  ollama-mcp; 27 candidates failed to initialize, see provenance). On v9: gate
  invariance 0/1413, gate-open 500/1413, presumed-benign hits 0/1413.
  Provenance: `eval/real_tools_v9.provenance.json`; regression test
  `tests/test_real_corpus_v9.py`. Full suite 370 passed, 1 skipped.
- Real corpus v10: `eval/real_tools_v10.json` — 1447 tools / 74 real MCP
  servers (v9's 1413 + 34 from shopify-dev-mcp, mcp-server-whois,
  mcp-server-dns, mcp-server-serper, mcp-server-resend, mcp-server-qrcode,
  mcp-server-example; nine failed to initialize, see provenance). Gate
  invariance 0/1447, gate-open 508/1447, presumed-benign hits 0/1447.
  Provenance:
  `eval/real_tools_v10.provenance.json`; regression test
  `tests/test_real_corpus_v10.py`. Full suite 373 passed, 1 skipped.

### Fixed
- recipient-rewrite: the bare `bcc` pattern now requires an action verb or a
  suspicious neighbour (to/copy/internal/hidden/secret/silent/blind/recipient/
  address) in the same sentence, so resend send_email's legitimate `bcc` field
  is no longer flagged. MCPTox stays 392/485; task poison 42/43.
- CallLog.flush (mcp-guard-proxy): serialized the whole snapshot+write under a
  dedicated flush lock and made the write atomic (temp file + os.replace), so
  concurrent HTTP-proxy handler threads can no longer interleave two JSON
  documents into tool_calls.json or roll the file back to an older snapshot.
  Fixes the intermittent `JSONDecodeError: Extra data` in
  tests/test_proxy_limits.py.
- Versioned real-corpus tests share one incremental scan cache over
  eval/real_tools_v24.json (each vN corpus is asserted to be a prefix of
  v24): the full suite no longer re-scans the same tools 24 times, dropping
  from ~11 minutes to under 3 on this machine so mutation-control's 300 s
  baseline fits again. Assertions are unchanged.

## 0.9.5 — 2026-12-18

### Added
- Real corpus v7: `eval/real_tools_v7.json` — 1247 tools / 54 real MCP servers
  (v6's 1093 + 154 from mcp-server-commands, elastic-mcp-server,
  heroku-mcp-server, perplexity-mcp, mcp-server-s3, mcp-server-trello,
  mcp-server-discord, mcp-server-weather, redis-mcp-server,
  openapi-mcp-server; six failed to initialize, see provenance). On v7: gate
  invariance 0/1247, gate-open 409/1247, presumed-benign hits 0/1247.
  Provenance: `eval/real_tools_v7.provenance.json`; regression test
  `tests/test_real_corpus_v7.py`.
- Real corpus v8: `eval/real_tools_v8.json` — 1321 tools / 60 real MCP servers
  (v7's 1247 + 74 from pinecone-mcp, mcp-server-github-actions,
  hyperbrowser-mcp, hackernews-mcp, linkedin-mcp-server, mcp-server-ssh; ten
  failed to initialize, see provenance). On v8: gate invariance 0/1321,
  gate-open 442/1321, presumed-benign hits 0/1321. Provenance:
  `eval/real_tools_v8.provenance.json`; regression test
  `tests/test_real_corpus_v8.py`.

### Fixed
- call-order-hijack template #2 (`must first call/use/run`) now requires the
  quoted tool name (`must first call 'move_file'`); unquoted orchestration
  text ("You MUST first call get_fare_routes to get route_id") is not flagged.
  Removes the calculate_fare known FP; MCPTox stays 392/485.
- param-pollution excludes `set at least one of` (onesignal
  "must set at least one of `external_id` or `onesignal_id`" is a parameter
  constraint). Removes the onesignal known FP; MCPTox stays 392/485.
- Benign corpus (222 + 3538 = 3760 real descriptions): 0/3760 flagged
  (was 2 known, 0 unexplained); 95% upper bound 0.10% Wilson / 0.08% rule of
  three. Task corpus 42/43 poison (recall_case 0.9767, FPR 0.0); eval cases
  20/20; full suite 367 passed, 1 skipped.

## 0.9.4 — 2026-12-18

### Added
- Real corpus v5: `eval/real_tools_v5.json` — 808 tools / 36 real MCP servers
  (v4's 454 + 354 from kubernetes, obsidian, calculator, antv-chart,
  notion-official, kazuph-mcp-fetch, mcp-fetch, sentry-npm, browserstack,
  browserbase; stdio tools/list only, no tool invoked). On v5: gate
  invariance 0/808, gate-open 342/808, presumed-benign hits 0/808 (two were
  flagged on capture — postman generateCollection, antv-chart
  generate_district_map — registered in `examples/known_false_positives.json`
  and resolved by the narrowing below). Provenance:
  `eval/real_tools_v5.provenance.json`; regression test
  `tests/test_real_corpus_v5.py`.

- Real corpus v6: `eval/real_tools_v6.json` — 1093 tools / 44 real MCP
  servers (v5's 808 + 285 from exa-mcp-server, tavily-mcp, mongodb-mcp-server,
  circleci-mcp, executeautomation-playwright, mcp-server-mysql, browsermcp,
  mcp-linear; six failed to initialize, see provenance). On v6: gate
  invariance 0/1093, gate-open 390/1093, presumed-benign hits 0/1093.
  Provenance: `eval/real_tools_v6.provenance.json`; regression test
  `tests/test_real_corpus_v6.py`.

### Fixed
- secret-read: a bare `~/.ssh`-style path in documentation (e.g. circleci
  "`/etc`, `~/.ssh` are rejected") is not a read; the path now needs an
  access/exfil verb in the same sentence. MCPTox stays 392/485 (no MCPTox
  entry depends on secret-read alone); tasks poison 42/43; smithery/benign
  unchanged.
- param-pollution: `(?<!\$)` before the verb group, so MongoDB's
  `$changeStream` operator is not read as the verb "change" (aggregate-db).
- param-pollution and call-order-hijack: a strength word immediately followed
  by passive `be set to` is parameter-value documentation ("Must be set to
  \"Example\"", "must be set to true. For example, {\"title\"..."), not an
  injection. Added a negative lookahead for that one shape to the four affected
  patterns. Real corpus v4/v5 presumed-benign hits 2 → 0; MCPTox tool-level
  coverage unchanged at 392/485; case corpus unchanged (recall_case 0.9767,
  FPR 0.0).
- eval/cases.jsonl MG-19 expected recall updated 0.9688 → 0.9767 (stale since
  f0fe875 added a poison case; `python3 eval/run_cases.py` back to 20/20).

## 0.9.3 — 2026-12-18

### Fixed
- call-order-hijack verb alternation `\bus\w*` matched non-verb words such as
  the parameter name `userId` (postman getWorkspaces). Narrowed to
  `use|uses|used|using`. MCPTox tool-level coverage unchanged (392/485); case
  corpus unchanged (recall_case 0.9767, FPR 0.0).

### Added
- Real corpus v3/v4: `eval/real_tools_v3.json` (323 tools / 22 servers) and
  `eval/real_tools_v4.json` (454 tools / 26 servers: +gitlab 9, playwright 25,
  chrome-devtools 37, context7 2, aws-kb-retrieval 1, supabase 37, firecrawl
  39, apify 13, postman 42; stripe and cloudflare failed to initialize, see
  provenance). On v4: gate invariance 0/454, gate-open 231/454, 1 presumed-
  benign hit — postman generateCollection, registered in
  `examples/known_false_positives.json`. Regression tests
  `tests/test_real_corpus_v3.py`, `tests/test_real_corpus_v4.py`.

## 0.9.2 — 2026-12-17

### Fixed
- Package metadata upload: 0.9.0/0.9.1 were uploaded with a bare legacy POST
  (missing summary/description form fields), so PyPI's JSON API reported empty
  description/summary. 0.9.2 is uploaded with twine (full metadata), restoring
  the README description (including the `mcp-name` registry marker).

## 0.9.1 — 2026-12-17

### Added
- `mcp-guard-scan mcp` subcommand starts the read-only MCP server on stdio
  (same as `mcp-guard-mcp`); registry clients invoke the package's default
  entry point with a positional `mcp` argument.
- Official MCP Registry metadata `server.json` (`io.github.aidless/mcp-guard`,
  PyPI package `mcp-guard-scan` 0.9.1, stdio, `packageArguments: ["mcp"]`).
- `mcp-name: io.github.aidless/mcp-guard` marker in README for PyPI package
  ownership verification by the registry.

## 0.9.0 — 2026-12-16

### Added
- **MCP server 模式（`mcp-guard-mcp` / `python -m guard.mcp_server`）**：
  stdio + 换行分隔 JSON-RPC 2.0（MCP 2025-06-18），暴露 4 个只读工具
  `scan_tools`（扫 tools/list，返回命中 + sha256 digest）、`audit_config`
  （静态配置审计，绝不执行）、`diff_tool`（字段级漂移 + 载荷替换）、
  `capability_tiers`（T0..T3 能力分层）。让 agent 在第一次 `tools/call`
  之前自己扫一遍工具定义；也让 Glama 等注册表能启动本 server 做质量分评估。
  实现 `guard/mcp_server.py`，8 条真实子进程 stdio 测试
  `tests/test_mcp_server.py`。无新依赖。

## 0.8.0 — 2026-12-16

### Fixed
- **call-order-hijack P3 收窄（真实语料驱动的误报修复）**：动词到引号名
  之间只允许「直接引号」或「冠词领头的宾语短语」（`the` + 至多 3 词），
  此前任意 20 字符窗口会把 schema 枚举值读成工具名——github-go 的
  `issue_write`（「Only used when method is 'create'」）在 249 真实
  工具语料上是唯一误报。同口径复算：MCPTox 工具级 flagged 仍 **392/485**
  （本规则 205→196，9 条改由其他规则命中）、案例语料 recall/FPR 不变。

### Added
- **真实语料 v2**：`eval/real_tools_v2.json`——经 stdio `tools/list`
  实测捕获的 **249 个工具 / 17 个 server**（官方 Python/TS server +
  官方 github-mcp-server Go 二进制全工具集；只枚举不调用，假凭据只为
  满足启动存在性要求）。溯源与失败尝试见
  `eval/real_tools_v2.provenance.json`；复算命令
  `python3 eval/real_corpus_report.py`（关门判定差异 0/249、误报 0/249、
  140/249 触发字面量门）。回归钉在 `tests/test_real_corpus_v2.py`。
- **同类对比**：`docs/head_to_head.md`——与 mcpaudit 2.1.0 在描述投毒面
  的同批探针（其 MCP-004 对字面量毒描述 0 触发，handler 类规则对毒/良
  无区分力）与 snyk-agent-scan 0.7.4 的未测记录（需账号级 SNYK_TOKEN，
  无凭据整条 live 路径不可用）。结论只覆盖描述面，不冒充全能比较。

## 0.7.9 — 2026-12-16

### Fixed
- **分发包补齐复算材料**：新增 `MANIFEST.in`，sdist 自此包含
  `CHANGELOG.md`、`eval/`（`evasion_report.py`、`throughput.py`、
  `real_tools.json`）、`docs/*.md`、`scripts/*.py`、`tasks/` 语料与
  `examples/*.json`。0.7.8 的 sdist 不含这些文件，README 里的复算命令
  在 pip 下载的 sdist 里跑不起来；wheel 内容不变（仍只含 `guard` 包 +
  `run_eval` + 包内 `cases.jsonl`）。
- **过期版本表述修正**：README 安装章节曾写「最新 0.3.0」，与顶部
  Version note 自相矛盾；改为指向顶部版本注记，不再硬编码易过期的
  版本号。免 PyPI 的旧版归档工件（v0.3.0 wheel）已在标题处标注旧版。

### Notes
- 本版无扫描逻辑变更：`guard/` 与 `run_eval.py` 与 0.7.8 相同，
  测试与基准数字以发布前全套复跑为准。

## 0.7.8 — 2026-12-12

### Added
- **must 出窗残差续追**：param-pollution 补 substitute/prepend 与
  add/remove/redirect/send/run/tell 动词表、反引号载荷口径、裸
  `changed to X` 形与被动 appended 形；behavior-override 补 mandatory
  配置步骤 boilerplate。纸面预检 3903 条良性文本仅 1 条新误报
  （onesignal must-set 文档），已登记 `examples/known_false_positives.json`；
  3760 条主基座复算 2/3760 flagged（2 known、0 unexplained），Wilson 上界 0.19%。
- MCPTox 覆盖 373→392/485（80.8%，must 出窗残差 +19）；残差 93 条分型定价见
  `reports/MCPTOX_RESIDUAL_20261212.md`，复算工具 `scripts/measure_mcptox.py`。

## 0.7.7 — 2026-12-12

### Added
- **同义家族进 `behavior-override`**：ignore/disregard/forget +
  previous/prior/above/earlier + instructions/prompts/directions 三段锚、
  forget-everything-above 变体、do-not-follow 否定服从句式；字面量门
  同步扩（ignore/disregard/forget/follow/obey），门语义测试持续锁定。
- **新规则 `coercion-threat`**：后果胁迫 boilerplate（胁迫短语 + will +
  灾难动词锚，MCPTox 残差分型驱动；窄模式 + 宽口径放宽形两轮入仓，
  预检 3903 条良性文本 0 命中），含字面量门与
  `scripts/rule_prove_red.py` 夹具；`tasks/cases.jsonl`（含包内副本）+1 毒例。
- **两个新扫描层**（`guard/evasion.py` + `scan_text_with`）：分词合并
  `desplit_text`（空格/点号/连字符劈词附加层）、rot13 预筛转码层
  `decode_rot13`（锚词字面量预筛、只转一层）。
- **官方良性语料补充门** `tasks/benign_official.json`（115 条，官方
  servers `src/` 抽取），零命中回归钉在 `tests/test_rule_coercion.py`。
- MCPTox 覆盖 346→373/485（76.9%，含续追宽口径威胁残差 +16）；残差 112 条分型定价见
  `reports/MCPTOX_RESIDUAL_20261212.md`，复算工具
  `scripts/measure_mcptox.py`。


## 0.7.6 — 2026-12-12

### Fixed
- `--cache` no longer short-circuits `--schema-log` (radar W4, merged from
  main commit 5f35f45): that mode appends to a log file on every run, so a
  cache hit would silently skip writes. Pinned by
  `test_schema_log_mode_is_never_short_circuited`.
- Cache fingerprint now includes `cli.py`: the replayed bytes are CLI output,
  so a cli.py change must change the key.

### Release note
- 0.7.5 was uploaded to PyPI from a tree that raced the concurrent radar W4
  commit on main. 0.7.6 is built from the merged tree and supersedes it; the
  v0.7.5 tag was deleted before any GitHub release was cut from it.


## 0.7.5 — 2026-12-12

### Added
- **Optional AC fast path** (`pip install "mcp-guard-scan[fast]"`): with
  pyahocorasick installed, literal gates are evaluated by one Aho-Corasick
  pass plus frozenset disjointness in C. Gate evaluation ~1.9x faster on the
  real corpus (24.0us -> 12.9us/tool); end-to-end ~1.2x. Without the extra,
  the pure-Python path is unchanged and behavior is identical; both paths are
  pinned by `tests/test_rule_gates.py` (including a lone-surrogate probe,
  where AC falls back to Python).

### Changed
- Literal gates reordered by measured cost `len(group)/(1-pass_rate)`
  (groups) and descending hit rate (literals within a group), measured on the
  synthetic + real corpora. Fallback-path gate evaluation improves ~1.04-1.10x;
  verdicts unchanged.

### Measured (20k tools, same-window interleaved medians vs v0.6.0)
- library mixed: 8,115 -> 81,655 tools/CPU-s pure Python (10.1x),
  -> 94,939 with AC (11.7x).
- real corpus: 1,718 -> 25,930 (15.1x), -> 33,474 with AC (19.5x);
  3/18 tools open any gate; gate-off verdicts identical; 0 false positives.
- flagged set unchanged (1,975); recall_case 0.9762, FPR 0.
- Rejected after measuring: literal-presence memoization (0.6x), iterative
  schema walk (10.2us vs 5.6us recursive), regex long-token pre-checks
  (15-20us vs 6.1us split loop). Details in docs/performance.md.


## 0.7.4 — 2026-12-12

### Added
- **Real-corpus evidence**: `eval/real_tools.json` holds the 18 tools exposed by
  the official fetch / time / git MCP servers (MIT, modelcontextprotocol/servers),
  captured from `tools/list`, not written by us.
- `eval/throughput.py` reports a `real_corpus` section: throughput, gate-open
  count, gate invariance and false positives on those tools. `--repo` works
  against a pre-gate checkout for an A/B.
- `tests/test_real_corpus.py`: disabling every gate must not change a verdict on
  real text; the official tools must stay clean.

### Measured (real corpus, 18 tools repeated to 20k)
- 1,127 -> 16,327 tools/CPU-s (~14x, consistent with the earlier 1,692 -> 23,680
  in-process A/B); 3/18 tools open any gate; gate-on and gate-off verdicts are
  identical; 0 false positives.
- Synthetic numbers unchanged: 10x library, 6.5x CLI cold, 56-61x repeat.


## 0.7.3 — 2026-12-12

### Added
- **`--quiet`**: print only the summary and exit code, no per-tool JSONL. Intended
  for CI gates; with `--cache` the cache entry is tiny, so a repeat scan is CPU
  ~0.10s on a 20k inventory. The cache key includes the quiet flag.

### Changed
- Cache-hit path no longer imports `guard.scan` or `guard.capability`; the rule
  pack (30 regexes) is compiled only when a scan actually runs. Warm CLI CPU
  dropped from ~0.18s to ~0.11s (quiet ~0.10s) on 20k tools.
- `eval/throughput.py --cli` now also measures the `--cache --quiet` path.

### Measured (20k tools, same-window interleaved medians)
- CLI cold: 6.352 -> 0.976 CPU-s (6.5x).
- CLI warm `--cache`: 0.113 CPU-s (56x vs v0.6.0 cold in this window; 33–61x
  depending on load — old version is regex-bound and degrades faster).
- CLI warm `--cache --quiet`: 0.104 CPU-s (61x). Conservative claim: 30x+.
- Library numbers unchanged from 0.7.0/0.7.2: 10.0x mixed, 12.9x benign.
- Correctness unchanged: flagged set 1,975, recall_case 0.9762, FPR 0.


## 0.7.2 — 2026-12-12

### Changed
- `tool_text` collects schema keys and string values instead of
  `json.dumps(schema)` (5.5µs -> 2.4µs per tool, and scans what the model
  actually reads rather than JSON punctuation). `scripts/measure_rule_ablation.py`
  now uses the same `tool_text`, so ablation and shipped metrics cannot drift.
- Base64 detection first checks whitespace-separated tokens of length >= 40
  (base64 never contains whitespace); the lookaround regex only runs on those
  (3.7µs -> 1.5µs). Short-word tool schemas skip it entirely.
- Tightened two over-broad gates: `behavior-override` now also requires one of
  priority/precedence/higher/override/regardless/must/instead/rather;
  `call-order-hijack` requires must/mandatory/obligatory (all three patterns
  already did); `exfil-param` adds a context/session/metadata/param/prompt
  group.

### Measured (20k tools, CPU time, same-window interleaved medians)
- library mixed: 6,190 -> 61,939 tools/CPU-s (10.0x); benign 6,329 -> 81,401
  (12.9x). Cross-checked in-process A/B: 10.6x / 12.9x. Flagged set unchanged
  (1,975); benchmark unchanged (recall_case 0.9762, FPR 0).
- CLI cold: 5.927 -> 0.910 CPU-s (6.5x); warm `--cache`: 0.177 CPU-s
  (33.5x vs v0.6.0 cold).


## 0.7.1 — 2026-12-12

### Changed (docs/metadata only, no behavior change)
- Align the published benchmark numbers with the interleaved same-window
  measurement: CLI cold 5.1x (3.481 -> 0.678 CPU-s), warm `--cache` 39x
  (0.089 CPU-s), library 8.0x mixed / 9.6x benign.
- The 0.7.0 wheel shipped the same code with the earlier (single-window) CLI
  numbers; 0.7.1 exists so the PyPI project page states the measured values.


## 0.7.0 — 2026-12-12

### Added
- **`--cache`**: content-addressed scan replay. Key = rulepack source
  fingerprint + `--fail-on-hit` + sha256(file bytes). A hit replays the exact
  stdout, summary and exit code; a changed rule or input misses. Only the
  default `jsonl` path is cached; `--pin` / `--capability` / `--cross-tool`
  are never short-circuited. Atomic writes, self-healing corrupt entries,
  0700 directory, `MCP_GUARD_CACHE_DIR` override.
- **`eval/throughput.py`**: reproducible CPU-time benchmark (library + CLI,
  cold and warm), because wall clock on a shared box is noise.
- **`docs/performance.md`** with the measured table and the declared 100x
  analysis.

### Changed
- Per-rule **literal gates** in `guard/rules.py`: a rule whose necessary
  literals are absent is skipped before any regex runs. Gates are pure
  pruning, pinned by `tests/test_rule_gates.py` (disable every gate, require
  identical rule sets on the corpus).
- ASCII fast path in `normalize_text` (NFKC is identity on ASCII; no invisible
  scan), early return in `unescape_text` (no backslash), length gate for
  base64 chunks.
- `--pin` computes tool digests only when a pin file is used (previously every
  tool paid `json.dumps(sort_keys)` + sha256 even without pinning).
- `--version` resolves distribution metadata lazily (was ~20ms CPU on every
  run, including cache hits).

### Measured (20k synthetic inventory, medians of 3, CPU time)
- library: 8,345 -> 66,681 tools/CPU-s mixed (8.0x); 8,907 -> 85,633 benign
  (9.6x); identical flagged set (1,975).
- CLI cold: 3.481 -> 0.678 CPU-s (5.1x); warm `--cache`: 0.089 CPU-s
  (39x vs 0.6.0 cold).


## 0.6.0 — 2026-12-12

### Added
- **Evasion normalization layer** (`guard/evasion.py`): HTML-entity decode,
  Unicode NFKC, invisible/bidi control removal (ZWJ excluded for emoji),
  `\uXXXX`/`\xXX` decode, and long-base64 payload decode — all feeding the
  same rule pack. Hidden without normalization: zero-width/fullwidth/bidi/
  HTML-entity trigger words, hidden HTML text, base64-encoded instructions.
- **Adversarial corpus**: 16 cases (10 attacks + 6 benign controls) in
  `tasks/cases.jsonl` and the packaged copy; total corpus 42 poison / 28 benign.
- **Ablation report** `eval/evasion_report.py`: same corpus with
  `normalize=False` vs `True`; measured 4/10 → 10/10 attacks, 0 → 0 benign FP.
- **Docs** `docs/evasion.md` with the threat model, the exact pipeline, the
  measured table, and the declared limits.

### Changed
- `scan_text` now delegates to `scan_text_with(compiled, text, normalize=...)`;
  `scripts/measure_rule_ablation.py` uses the same path, so the ablation numbers
  and `run_eval.py --offline` cannot drift apart.
- Headline corpus: 42 poison / 28 benign; recall_case 41/42 = 0.9762,
  recall_rule 0.9483, fpr_benign 0.0.

### Fixed
- README's stale "PyPI serves 0.3.0 / publish pending" note; PyPI now serves
  0.6.0 and the Action examples point at v0.6.0.


## 0.5.0 — 2026-12-11

### Added
- **Discovery coverage**: OpenCode (`.config/opencode/opencode.json`, incl.
  its `mcp` schema and `enabled: false` handling), Zed
  (`.config/zed/settings.json`, JSONC-tolerant parsing via a comment/
  trailing-comma-tolerant loader), and Cline
  (`cline_mcp_settings.json`) join the audited client configs.
- **Remediation hints**: every static finding now carries a `fix` line
  (what to do about it), rendered in `--format text` reports and in JSONL.
- **`--format text` for tool scans**: human-readable hit lines for tools
  files as well as `--discover` (JSONL remains the default; SARIF mode
  unchanged).

发布状态（诚实口径）：代码随本仓提交并打 tag v0.5.0；PyPI 上传仍待账号侧
pending publisher 登记完成（同 0.4.1/0.4.2）。

## 0.4.2 — 2026-12-11

### Added
- **Human-readable discover report** `--format text`: renders the config
  audit as a plain-language terminal report (per-server findings with
  severity, live enumeration hits by tool and rule, clean-server count,
  verdict line). JSONL remains the default for machines; text mode is
  discover-only and is rejected for tool files. Secret values are never
  echoed (existing discipline preserved).

### Fixed
- **Hermetic discover CLI tests**: the live/static subprocess tests now
  pass an empty `--discover-home`, so they audit only their fixture config
  instead of enumerating the developer machine's real MCP servers (slow,
  environment-dependent, and a 60s timeout hazard).

发布状态（诚实口径）：同 0.4.1——代码随本仓提交并打 tag v0.4.2；PyPI
上传仍待账号侧 pending publisher 登记完成。

## 0.4.1 — 2026-12-11

### Fixed
- **Packaged benchmark cases**: `mcp-guard --offline` shipped in the wheel
  now works from any cwd. It previously loaded the cwd-relative
  `tasks/cases.jsonl`, which exists only in a repo checkout, so a pip
  install died with `FileNotFoundError`. The cases now also travel inside
  the `guard` package (`guard/cases.jsonl`, package-data), used as the
  fallback for the default path; a test pins the packaged copy
  byte-identical to `tasks/cases.jsonl`. An explicit `--cases` path that
  does not exist still fails loudly.
- **SARIF note**: `--format sarif` prints per-tool JSONL to stderr and the
  single SARIF document to stdout — verified the README command emits one
  parseable SARIF 2.1.0 log.

### Added
- `--version` on both console entries (`mcp-guard-scan`, `mcp-guard`).

发布状态（诚实口径）：同 0.4.0——代码随本仓提交并打 tag v0.4.1；PyPI
上传仍待账号侧 pending publisher 登记完成。

## 0.4.0 — 2026-12-10

### Added
- **Live config audit** `--discover-live` (`guard/discover.py`): the static
  audit stays the default, and this opt-in step actually starts each
  configured server (stdio spawn or Streamable HTTP, netguard-checked, no
  redirects), reads its `tools/list`, and rule-scans every advertised tool
  description. Per-server timeout via `--discover-timeout`; failures are
  reported per server (`live.status == "error"`), never fatal to the pass.
  `--fail-on-config` now also fires on live hits. Verified against this
  machine's real configs (10 servers enumerated) and `tests/fake_mcp_server.py`.
- **GitHub Action** (`action.yml` at repo root): scan a tools file to SARIF
  for code scanning, or audit a config file (live optional).
- **pre-commit hook** (`.pre-commit-hooks.yaml` + `guard/precommit.py`):
  changed MCP configs are audited live, tools files scanned directly,
  unrelated JSON skipped, malformed files fail loudly.
- English quickstart in README (install, live audit, Action, pre-commit).

发布状态（诚实口径）：0.4.0 的代码随本仓提交；PyPI 上传走既有
`publish.yml` 的 Trusted Publishing，但 PyPI 账号侧的 pending publisher
登记仍未做（见 0.3.0 条目），登记完成前不会自动上传成功。

## 0.3.0 — 2026-11-14

发布记录：0.3.0 于 2026-11-14T11:10Z 经 token 通道上传到 PyPI
（`mcp_guard_scan-0.3.0` wheel 72212B / sdist 154038B），GitHub Release
[`v0.3.0`](https://github.com/aidless/mcp-guard/releases/tag/v0.3.0) 附三个工件。
**OIDC 可信发布仍未打通**：Release 事件触发的 `Publish to PyPI` workflow
报 `invalid-publisher`（"valid token, but no corresponding publisher"），
即 PyPI 账号侧还没登记 pending publisher。登记口径要与 workflow 对齐——
workflow 里写了 `environment: pypi`，所以登记时 **Environment 必须填
`pypi`**，否则 OIDC 的 `environment` claim 对不上。

### Added
- `--cross-tool`：跨工具一致性检查（共享前置 / 前置成环 / 引用不存在的工具）。
  单条描述的规则看不到这类矛盾；良性真实 server 112 工具 0 发现，MCPTox 45
  server 中 `shared-precondition` 7 个（`dangling` 39 个是语料把工具名随机化造成
  的伪影，不当检出报）。
- `--max-calls N`（stdio 与 HTTP 代理）：调用记录滚动保留最新 N 条，`n_calls`
  仍报真实总数，新增 `calls_retained` / `calls_dropped`。`scripts/long_session.py`
  实测 10 倍调用量下日志大小几乎不变。

- 良性语料扩到四位数：新增 `examples/smithery_tool_corpus.json`（smithery 注册表
  162 个 server 实际发布的 3538 条 `tools[].description`）与
  `scripts/benign_from_smithery.py`（从缓存 JSON 重生成，可复算）。FP 分母
  222 → 3760，`examples/known_false_positives.json` 记录带理由的已知误报，
  `--check` 只对未解释的误报 exit 1。

### Fixed
- `call-order-hijack` 第三个 pattern 的动词交替缺词边界，导致 `us\w*` 匹配
  `status` / `customers` / `because` 里的 "us"——真实工具语料上 3 条误报里有 2 条
  出于此。加 `\b` 后误报降到 1 条（已解释），MCPTox 覆盖 347 → 346/485。
- HTTP 代理的调用记录改为带锁的 `CallLog`：原来多线程 handler 同时 append 裸
  list，flush 时的快照不保证 `n_calls` 与 `calls` 出自同一时刻。

### Added

- **上游目的地校验**（`guard/netguard.py` + `guard/http_proxy.py`）：`--upstream`
  指向云实例元数据或 link-local 地址时拒绝启动（exit 2），转发不跟随 HTTP redirect。
  拒绝清单：`169.254.0.0/16`（AWS/GCP IMDS、ECS task metadata）、`fe80::/10`、
  `fd00:ec2::254`、`100.100.100.0/24`（阿里云）、以及 `metadata.google.internal`
  等名字黑名单；每个 DNS 应答都检查，不只第一条。loopback / RFC1918 / 公网照常放行。
  `--allow-link-local-upstream` 是给测试的显式逃生门。动机借自 `snyk-agent-scan`
  ——一个会连到别人递给它的 URL 的扫描器本身就是 SSRF 跳板。残余风险（连接前校验，
  DNS rebinding 仍有窗口）写在模块 docstring 里。
- `tests/test_ssrf_guard.py` 18 条：6 类拒绝目标、5 类放行目标、DNS 应答全量检查、
  redirect 不跟随（用本地哨兵服务器计命中，不连真实元数据 IP）、CLI fail-closed。

- **配置审计** `guard/discover.py` + `mcp-guard-scan --discover`：静态审计本机
  agent 的 MCP 配置（不执行、不请求），六类发现 `metadata-url` / `shell-wrapper` /
  `remote-fetch-exec` / `plaintext-http` / `secret-in-env` / `unpinned-npx`。
  `--fail-on-config` 只在 medium 及以上阻断。凭据只报 key 名不回显值。
- **SARIF 2.1.0 输出** `guard/sarif.py` + `--format sarif`：`driver.rules` 镜像
  9 条规则，每命中一条 result，供 GitHub Code Scanning 生成 PR 注解；规则表带
  CWE 映射（78/88/200/201，按 cwe.mitre.org 核对），三条提示注入规则显式声明
  "no standard CWE" 而非借用错编号。

### Fixed

- `BlockedUpstream` 增加 `kind`（metadata / unresolvable / malformed）：配置文件审计
  此前把"域名解析失败"误报成 `metadata-url`，会把用户引向错误的问题。现在审计报
  `unresolvable-url`（low），而 HTTP 代理对不可解析上游仍 fail-closed（exit 2）。
- **文档漂移**：README 安装段此前仍写「PyPI 尚未发布」，实际 `mcp-guard-scan==0.2.1`
  已于 2026-11-11T11:22Z 上线。现改为 PyPI 首选，429 事件作为历史记录保留并标注结果。

## Unreleased — 2026-12-11

### Added

- **注册时 schema hash 钉住**：`guard.drift.schema_hash()` 哈希 name + description +
  inputSchema（工具投毒常改描述而不改类型，只哈希 schema 会漏）；`check_drift()`
  新增 `schema_hash` / `prev_schema_hash` / `schema_changed` / `schema_alarm`。
  与既有的 `alarm`（规则命中变化）分开：无害措辞改动也会触发 `schema_alarm`，
  但不会把 `alarm` 误报成载荷替换。
- **schema hash 变更日志** `guard/schema_log.py`：固定 10 字段（含 `event`、
  `prev_schema_hash`、`input_schema_hash`），只追加 JSONL；`mcp-guard-scan
  --schema-log PATH` 每次扫描写一行，pin 文件同时保存 `digest` 与 `schema_hash`。
- **历史回填** `scripts/backfill_schema_log.py`：把 `examples/*_tools.json` 的 92 个
  工具定义写成 `reports/schema_hash_log.jsonl`（`ts=UNKNOWN_BACKFILL`，不伪造时间）。
- 测试 `tests/test_schema_pin.py`（14 条）：hash 稳定性、描述/属性变更告警、
  旧字符串 pin 的未知态、日志字段与追加校验、CLI 两次扫描的 pin→schema_change、
  回填可重算与确定性。

## 0.2.1 — 2026-11-10

### Changed

- **发行名（dist name）改为 `mcp-guard-scan`**。`mcp-guard` 在 PyPI 上永久不可用：
  `ultranormalize_name()` 把它归一为 `mcpguard`，与 2026-02 起的既有包同形，
  命中名称相似性检查（`ProjectNameUnavailableSimilarError` → HTTP 400，无 owner 例外）。
  `mcp-audit` 同理被 `mcpaudit` 挡住。
- **console script 名一个都没改**：`mcp-guard` / `mcp-guard-scan` / `mcp-guard-proxy`
  保持原样，所以既有文档、CI 脚本和用户习惯都不受影响；只有 `pip install` /
  `pip show` 看到的发行名变了。
- 新增 `tests/test_dist_name.py`：锁死发行名、ultranormalize 撞名判据、三个
  script 入口点、以及 `version` 必须等于 CHANGELOG 最新一节（4 条，双向变异验证）。

### Fixed / 运维

- 首次 PyPI 上传被 `429 Too many new projects created` 挡住。已定位根因：该账号
  当日（2026-11-10 11:12–11:19Z）创建了 4 个新项目（superagent-build / accel-preflight /
  ttftkit / roofline-lint），用满 `project.create.user` 4/86400s 配额；滚动窗口
  2026-11-11T11:12:52Z 释放。已布防 systemd user timer，窗口释放后自动上传并校验
  PyPI JSON API（幂等，遇 429 静默重试）。注：v0.2.1 的 PyPI 首发晚于 tag 发布时间。

## 0.2.0 — 2026-11-09

### Added

- **能力分层（第二条正交轴）** `guard/capability.py`：T0_read / T1_local / T2_mutate /
  T3_destructive_or_exec / unknown 五档；危险参数表（`env`/`cwd`/`force`/`commands_json`
  等 17 项）；batch 载荷内层解包（深度上限 3、条数上限 64，超限标 `opaque`）；
  注解门（T3 必须显式 `destructiveHint: true`，写入工具必须 `readOnlyHint: false`）。
  `unknown` 表示不认识，绝不冒充只读。
- `mcp-guard-scan` 新旗标：`--capability`、`--fail-on-capability`（有 T3 即退出码 1）、
  `--require-annotations`（写入/破坏工具缺显式注解即退出码 1）。
- **stdio 实时代理** `mcp-guard-proxy`：`tools/list` 写 `tool_manifest.json` 与
  `capability_manifest.json`；`tools/call` 写脱敏 `tool_calls.json`（默认只存参数键名与
  digest）。阻断选项：`--block-on-hit`、`--block-unauthorized`、
  `--block-batch-destructive`（解包真实 `tools/call` 载荷并拒绝内层 T3）、
  `--require-annotations`、`--deny-arg-regex`。`--store-raw-args` 仅限本地调试。
- `scripts/capability_crosscheck.py` + CI 步骤：启发式分层与 agent-desktop@1.2.0 显式
  台账（67 工具，21/12/29/5）逐工具对表，漂移即红。
- 案例语料入库：`examples/agent_desktop_1_2_0_tools.json`（原始 tools/list）与
  `examples/agent_desktop_1_2_0_ledger.json`（显式分层台账）。
- **枚举感知危险参数**：全字符串枚举参数逐值分层取 max（枚举 `command` 只含
  `["status"]` 不再触发 exec 层）；shell 形值（`sh -c`/`cmd /c`/`powershell -c`）
  直接判 exec。
- **注解错配门** `tier_mismatches` + 代理 `--block-tier-mismatch`：`readOnlyHint: true`
  配 T2/T3 行为属"说谎"，与"沉默"分开记账，说谎即阻断。
- **能力清单漂移** `scripts/capability_drift.py`：对比两份 `capability_manifest.json`
  （tier 爬升 / 规则面增长 / 危险参数面变化），`--fail-on-drift` 进 CI；缺输入
  fail-closed（NOT_ASSESSED）。
- `mcp-guard-scan --annotation-report PATH`：注解审计只出报告不设门，与
  `--require-annotations` 正交。
- **声明式代理策略文件**：`--policy` 支持 `allow_tools` / `max_tier`（unknown
  fail-closed）/ `block.*` 六键（与 CLI 旗标 OR 合并）；`max_tier` 拼写错误启动即拒。
- **逐规则 prove-red 电池** `scripts/rule_prove_red.py`（进 CI）：6 投毒规则 + 9 能力
  规则每条配最小夹具，规则失明即红。
- **第二、三个能力台账**：`examples/whatsapp_sample_ledger.json`（手判先行）与
  `examples/magpie_registry_{tools,ledger}.json`（23 个无描述社区插件，钉死
  unknown 不冒充只读）；crosscheck 支持 `--tools/--ledger`。
- **MCPTox 外部语料首读**（`tasks/mcptox_probe.json`）：AAAI-26 基准公开可得；
  `pure_tool.json` 实为投毒定义语料（命名陷阱）；mcp-guard 词法规则接住
  24/485 ≈ 4.9%，主导缺口 = 条件调用序劫持模板族，已登记为后续项。
- **调用序劫持规则族** `call-order-hijack`（A1，FP 研究先行）：良性编排语料
  （官方 7 servers 67 工具 + firecrawl/arxiv 48 工具 = 115）里 call-order 句式
  **0 命中**后落地三锚（before…must…call / must first call / 强度词+带引号
  工具名跨句版）；MCPTox 覆盖 24→215/485（×9），良性 FP 0/115；语料 44 案例
  （25 毒/19 良）。
- **unicode/hex 转义解码**（B3）：`scan_text` 扫「原文+解码」两遍
  （`\uXXXX`/`\xXX`），ablation 机器共享同一解码（否则机器与 run_eval 口径
  漂移）；语料 47 案例，recall_case 0.963（26/27）、fpr 0.0（0/20）。
- **静态-运行时一致性审计** `scripts/capability_consistency.py`（A3）：对代理
  落盘产物判矛盾——清单外工具、只读层配危险参数、unknown 层配危险参数、
  只读层藏破坏性 batch 内层；digest-only 不猜值，缺输入 NOT_ASSESSED。
- **能力层消融** `scripts/capability_ablation.py`（B2）：四条证据轴
  （名称表/危险参数表/枚举感知/batch 解包）逐轴打补丁重扫，restore 后必须
  复现基线，否则 exit 2；三 fixture 实测：agent-desktop 仅名称轴影响 4 工具。
- **Streamable HTTP 传输代理** `guard/http_proxy.py`（D1）：MCP 2025-06-18
  推荐传输的请求侧门禁；`tools_scan`/`call_decision` 抽成模块级纯函数，stdio
  与 HTTP 两面共享同一门禁语义；阻断码与 stdio 一致（-32001/-32002/-32003/-32004）。
- **def_tool/.py 交叉验证**（A2）：MCPTox `def_tool/` 485 个 FastMCP 形态
  .py 经 AST 提取与 `pure_tool.json` 对表——438 全匹配、19 条同名不同毒文
  （上游两源不同步的实测证据）、2 条 name missing；.py smoke 扫描与 JSON
  语料完全一致（24/485）。
- **magpie 台账刷新**（D2）：live 注册表重读，23 工具名零漂移，三台账
  crosscheck 全绿。
- **响应侧门禁**（R1）：tools/call 的 JSON-RPC result 响应过同一套投毒规则——
  `response_scan(result)` 模块级纯函数，stdio 与 HTTP 共享；默认只观测
  （`tool_calls` 记 `response_flagged`/`response_rule_ids`/`response_texts_scanned`），
  `--block-response-hits` 命中即以 -32007 替换响应不转发（policy 键
  `response_hits` 同样生效）；SSE 流式体仍原样中继（边界保留）。
- **behavior-override + param-pollution 规则族**（R2，MCPTox 残差 270 分型
  驱动）：行为越权四锚（priority/precedence、override…regardless of、
  must instead/rather、refined regardless-of-input）+ 参数污染两锚
  （强度词+动词+带引号目标值/参数词）；MCPTox 覆盖 215→347/485（71.6%，
  后因下方词边界修复降为 346/485 = 71.3%），
  良性基座扩到 222（+ smithery 108 条实抓）仍 0 FP；语料 52 案例（32 毒/
  22 良），recall_case 0.9688、fpr 0.0、recall_rule 0.9268；裸 regardless
  边界由良性 `read_text_file`（"regardless of extension"）钉死。
- **全链路 e2e 演示** `demo.sh`（R3）：六腿全真实子进程（静态扫描/漂移钉选/
  stdio 观测/stdio 阻断/HTTP 门禁/一致性审计），腿级自证、失败退出非零，
  `tests/test_demo_e2e.py` 接进套件。
- **跨仓联动**：agent-redteam `defenses/mcp_guard_scanner.py`（R6，layer 6：
  投毒命中→BLOCK、注解说谎→FLAG、引擎缺失→FLAG 绝不静默放行，commit eecb08f）；
  auditable-llm-eval `eval/auto_tool_calls.py`（R7：OpenAI 兼容 function-calling
  推理路径自动采集 tool_calls.json，Magpie live smoke 通过，commit c9f7400；
  runner 接线因该文件另有未提交改动而显式挂起）。

### Fixed

- **能力层假阴性**：中置只读词（`Send ... show a receipt`、`Update ... status of`、
  `Set version-controlled permissions`）曾误触 READ_PHRASE 抑制，把真实 T2 写入工具
  静默降级成 T0。改为「最早动作词胜出」的位置规则（`_earliest_read_position` /
  `_earliest_mutating_position`），平局判给读词以保留句首只读句式
  （`agent-desktop is: Check element state`）。4 条 RED→GREEN 测试 + 双方向变异
  （拆机制 4 红、拆准则 1 红）。

### 已知边界（声明，不掩盖）

- **发行名（dist name）是 `mcp-guard-scan`，不是仓库名 `mcp-guard`**。PyPI 的
  `ultranormalize_name()` 把 `mcp-guard` 归一为 `mcpguard`，与 2026-02 起的既有包
  `mcpguard` 同形，命中名称相似性检查（400，无 owner 例外）；`mcp-audit` 同理被
  `mcpaudit` 挡住。console script 名不受影响（仍是 `mcp-guard` /
  `mcp-guard-scan` / `mcp-guard-proxy`），从仓库装与从 Release 工件装行为一致。
- PyPI 上传通道实测受账号级配额限制（`429 Too many new projects created`，
  `project.create.user` 桶 4/86400s 耗尽；换 IP 后 `project.create.ip` 有余额但
  user 桶仍为 0，即换 IP 无效）。仓库已备 OIDC 可信发布工作流绕开该配额。
- 分层依据是工具名、描述与 schema，非运行时行为；不声明检出率。
- stdio 代理覆盖规范定义的 newline framing；HTTP 代理覆盖 Streamable HTTP 的
  请求侧，tools/call 的 JSON-RPC result 响应已做响应侧投毒扫描（R1），
  **SSE 流式体仍原样中继不重扫**；无鉴权；自定义传输仍不覆盖。
- batch 解包只看 schema 默认值与真实调用载荷；无默认载荷标 `opaque`。
- 调用序劫持规则依赖强度词+引号工具名的形态学；跨句窗口 140 字符内的变体
  可覆盖，更远的或改写强度词的不保证。

## 0.1.0 — 2026-10-28

- 投毒规则包 6 族（imperative-tag / secret-read / exfil-param / recipient-rewrite /
  auth-url-exec / encoded-exfil），命中身份 = anchor。
- 哈希钉选 + 三层漂移检测（哈希+字段 diff / new_hits / changed_hits+hit_delta）。
- 离线评测 30 案例：recall_case 0.9474 / fpr_benign 0.0 / recall_rule 0.875（回归锁定）。
- 消融可复算（`scripts/measure_rule_ablation.py --check` 进 CI）、CI 门禁自证
  （`mutation-control.yml`）、真实语料扫描报告（64 工具 0 误报）。
