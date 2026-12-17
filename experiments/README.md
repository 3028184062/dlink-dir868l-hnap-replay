# Optional experiment appendix

These are the original research scripts, retained as optional supporting evidence for one HNAP1 capture-replay vulnerability. They are not separate CVE candidates. Reviewers do not need to run them; use `../poc.py` for the minimal public demonstration.

The copied scripts use their original helper imports. Run them from this directory so Python can find `hnap_replay_test.py` and `hnap_set_replay_test.py`. They do not import the public `../hnap_common.py` helper.

| Script | Original experiment | Purpose | Special conditions |
|---|---|---|---|
| `hnap_replay_test.py` | T1-T5 | Baseline authentication, read-only byte-exact replay, timestamp handling, and `(uid, PrivateKey)` binding | Shared base module for several other scripts |
| `hnap_set_replay_test.py` | E1 | Replayed Set* actions for syslog, device name, and same-session administrator password change | Changes and restores configuration; performs multiple logins |
| `hnap_ts_mechprobe.py` | E6 | Timestamp high-water-mark probes, including equal timestamps, lower timestamps, and integer saturation | Multiple sessions and intentionally rejected requests |
| `hnap_window_probe.py` | E2 | Same-session idle behavior, sliding session refresh, and pinned-timestamp behavior | Runs for approximately 82 minutes |
| `hnap_logout_probe.py` | E3 | Server-side logout revocation and post-logout replay rejection | Revokes its test session and performs another login |
| `hnap_e4_reboot_test.py` | E4 | Reboot-related configuration replay and old-session behavior | Requires the target to have been rebooted first; contains a historical old uid for that experiment |

General invocation:

```bash
HNAP_HOST=<device-ip> HNAP_PWD=<admin-password> python3 <script-name>
```

Use only an owned or explicitly authorized isolated laboratory target. These scripts preserve the original research behavior: some print `PrivateKey` or uid values, some have laboratory-specific comments or historical constants, and the long/reboot tests are unsuitable for the default public check. Redact all session and credential material before publishing output.

The original experiments reported request spacing of at least two seconds and limited login attempts to avoid the unrelated `login_antihacker` lockout. Do not run multiple experiment scripts concurrently against the device.

The original scripts write raw responses under `/tmp/`. Those responses can contain sensitive session-derived or configuration data and must not be uploaded without review and redaction.

These scripts are evidence from the original investigation, not freshly validated public-entry-point code. The original investigation ran its HNAP1 replay experiments on 2026-10-21 (read-only actions) and from 2026-10-29 onward (the E-series Set* replay and mechanism probes), against the same firmware 2.05WWB02 FirmAE full-system QEMU environment. Do not describe the appendix scripts as rerun during repository preparation.
