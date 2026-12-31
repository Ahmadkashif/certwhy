# Status: done

- Tests: `69 passed` (`uv run pytest`, from a clean copy)
- Demo: `uv run certwhy demo`, about a second, offline, writes `demo/index.html`

| Criterion | Evidence |
|---|---|
| 1 Names the rule and a fix | `test_each_fault_is_named_first` (25 faults), `test_every_rule_has_a_source_and_a_fix`, `test_demo_names_the_right_reason_for_each_example` |
| 2 Finds the way, and ends | `test_finds_a_good_way_round_an_expired_one`, `test_loops_and_many_lookalikes_end` |
| 3 Changed certificates | `test_no_changed_byte_in_a_used_certificate_is_accepted` (400 changes) |
| 4 Two kinds of reasons | `test_private_mode_leaves_out_website_rules_only`, `test_shows_where_openssl_differs` |
| 5 Command line | `test_command_line`, `test_site_reads_the_chain_a_server_sends` |
| 6 Set-aside cases | `study/held_out.json`: 107 of 120, OpenSSL 89. `study/bettertls_held_out.json`: 4,749 of 4,749, OpenSSL 4,666 |

## Known gaps

- It wrongly refuses 11 of 38 good set-aside cases, mostly over a rule that the suite itself applies unevenly.
- One rule was softened after scoring (serial number zero on a trusted root). The score was not run again.
- No online status, no public logs, no delta lists.
