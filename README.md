# D-Link DIR-868L HNAP1 Capture-Replay PoC

## Summary

A capture-replay vulnerability affects the HNAP1 authentication mechanism in D-Link DIR-868L hardware revision B1 firmware 2.05WWB02.

| Field | Value |
|---|---|
| Vendor | D-Link |
| Product | DIR-868L Wireless AC1750 Dual-Band Gigabit Router |
| Hardware revision | B1 |
| Tested firmware | 2.05WWB02 |
| CWE | CWE-294: Authentication Bypass by Capture-replay |
| Component | HNAP1 SOAP handler in the `cgibin` binary |
| Endpoint | `POST /HNAP1/` |
| Replay authentication | No attacker credentials after capturing a valid request |

The server uses a per-session monotonic high-water mark over a client-supplied timestamp. An equal timestamp remains acceptable. There is no request nonce, replay cache, or clock binding that invalidates an accepted request.

This is one vulnerability and one disclosure record. T1-T5, E1-E6, and the other experiment identifiers are supporting tests of the same HNAP1 replay and timestamp-validation defect, not separate CVE candidates.

Only firmware 2.05WWB02 was tested. The earliest affected version is unknown. Dynamic results in the original investigation came from FirmAE full-system QEMU emulation, not a physical device.

## Threat model and prerequisites

A network-adjacent attacker must be able to observe plaintext HTTP management traffic between an administrator and the device. The attacker needs the complete captured request, including its `SOAPAction`, `HNAP_AUTH`, timestamp, `uid` cookie, and SOAP body. The captured session must not have expired or been revoked by logout.

The attacker does not need the administrator password or the session `PrivateKey` to resend that captured request. The replay bypasses the intended request-freshness and single-use properties; it does not bypass the separate binding between the session cookie and its private key.

The attacker can cause captured actions to execute again. Previous same-session experiments confirmed repeated configuration changes through `SetSysLogSettings`, `SetDeviceSettings`, and `SetDeviceSettings/ChangePassword`. Periodic accepted requests also refresh the session's idle timeout. Replaying a password-change request repeats its captured change but does not reveal the password.

Replay alone does not provide arbitrary configuration reads. A captured `Get*` response exposes only what the administrator requested during capture. Exploitation from outside the LAN and acquisition of a traffic-observation position on a switched network were not demonstrated.

The administrator password plays no role in the vulnerability. In the PoC, `HNAP_PWD` is used only once, to log in and issue the single authenticated request that represents captured traffic. The vulnerability is the replay phase: it requires no new login and no re-authentication, and the completely identical `HNAP_AUTH`, timestamp, `uid`, `SOAPAction`, and SOAP body execute `SetSysLogSettings` a second time. The empty administrator password seen in the QEMU test logs is a laboratory state of the FirmAE emulation after reboot, not a prerequisite of the vulnerability; any administrator password produces the same replay result.

## Environment and dependencies

- An owned or explicitly authorized DIR-868L B1 running firmware 2.05WWB02, or its isolated FirmAE full-system QEMU instance.
- HNAP1 enabled and reachable over plaintext HTTP.
- Python 3 and the `requests` package.
- Network access from the test host to the device.
- The laboratory administrator password to establish a baseline session. The replay itself reuses the resulting authenticated request without recalculating its HMAC.

Install the dependency:

```bash
python3 -m pip install requests
```

Verified environment: Python 3.10.12, requests 2.32.3, executed on 2026-12-17 against the FirmAE full-system QEMU emulation of firmware 2.05WWB02.

## Repository layout

- `poc.py`: the only required entry point; fast same-session SetSysLogSettings replay and read-back verification.
- `hnap_common.py`: shared HNAP login, authentication, SOAP, replay, and restoration helpers for the public entry point.
- `experiments/`: optional original research scripts and their appendix notes. They are not required for review.
- `evidence/`: the three `poc_run*.log` execution logs and the evidence notes.

The two top-level Python modules must remain in the same directory. The optional scripts have separate imports documented in `experiments/README.md`.

## Reproduction steps

1. Use an isolated laboratory and start the authorized device or emulator.

2. Set the device address and laboratory administrator password:

   ```bash
   export HNAP_HOST="192.168.0.1"
   read -rsp "HNAP administrator password: " HNAP_PWD
   export HNAP_PWD
   printf '\n'
   ```

   For an explicitly empty laboratory password, use `export HNAP_PWD=""`. Do not test an uninitialized or third-party device.

3. From the repository root, run only the main entry point:

   ```bash
   python3 poc.py
   ```

4. The script logs in and reads the original `SysLog` and `IPAddress` values.

5. It constructs an authenticated `SetSysLogSettings` request with `SysLog=true`, `IPAddress=10.10.10.10`, and the fixed timestamp `1000000000`. It sends that request once and confirms the configuration change by read-back. This is the request representing captured traffic.

6. It restores the original settings so the replay has an observable effect.

7. It resends the same application headers and SOAP body without recalculating `HNAP_AUTH`. The timestamp, HMAC, `uid`, `SOAPAction`, and body are unchanged.

8. It reads the settings again. A second confirmed change to `SysLog=true` and `IPAddress=10.10.10.10` proves that the repeated authenticated request was accepted and re-executed.

9. A `finally` cleanup restores the original values and verifies them by read-back. If restoration fails, the script prints the original values and a manual-restoration warning. Do not discard that output.

All action requests are separated by at least two seconds. Login failure is not automatically retried, reducing the chance of triggering the unrelated `login_antihacker` lockout. The fixed timestamp is reused for every request so a read-back with a smaller timestamp cannot interfere with the watermark test.

The default path does not reboot the device, run the approximately 82-minute window experiment, test Internet-side exploitation, start a shell, or install persistence. It temporarily changes only the remote syslog setting and restores it afterward. Interrupting the process can still leave a warning requiring manual restoration.

## Expected result

A successful run includes:

```text
[+] Laboratory login succeeded; session secrets are not displayed.
[+] Original settings read: {'SysLog': 'false', 'IPAddress': ''}
[+] Captured request was accepted and confirmed once.
[+] Settings reset before replay.
[REPLAY] No new login, no re-authentication, no HMAC recalculation:
         resending the original HNAP_AUTH, ts, uid, SOAPAction, and body.
[VULNERABLE] The identical HNAP_AUTH, timestamp, uid, SOAPAction,
             and SOAP body re-executed SetSysLogSettings.
             Read-back confirmed SysLog=true, IPAddress=10.10.10.10.
[+] Original syslog settings restored and verified.
[+] No reboot, long-window probe, or persistent payload was used.
```

The `[REPLAY]` lines appear immediately before the replayed request is sent: no new login occurs, no credential is re-authenticated, and `HNAP_AUTH` is not recalculated. Everything between `[+] Settings reset before replay.` and the read-back confirmation is the unchanged original request being resent.

This exact output was observed three consecutive times on 2026-12-17 against the FirmAE full-system QEMU emulation of firmware 2.05WWB02 (logs in `evidence/poc_run1.log` through `poc_run3.log`; all three runs exited with code 0).

`[VULNERABLE]` requires both acceptance of the identical replay and independent read-back confirmation of its effect. An HTTP 200 response alone is insufficient.

`[NOT VULNERABLE]` means that replay was not confirmed after a valid baseline and initial configuration change. It is a result for this tested version and state, not a guarantee for other firmware or actions.

`[INCONCLUSIVE]` identifies setup, login, connectivity, missing baseline data, or interruption before a valid replay conclusion. A login failure or network error must not be interpreted as proof that the issue is fixed.

## Optional experiments

Reviewers only need `python3 poc.py`. The scripts in `experiments/` are retained as research evidence for the same root cause:

- `hnap_replay_test.py`: T1-T5 baseline authentication, byte-exact replay, timestamp behavior, and session-key binding.
- `hnap_set_replay_test.py`: E1 Set* replay effects for syslog, device name, and same-session password changes, with restoration.
- `hnap_ts_mechprobe.py`: E6 timestamp-watermark mechanism probes.
- `hnap_window_probe.py`: E2 long attack-window measurement; approximately 82 minutes.
- `hnap_logout_probe.py`: E3 server-side logout revocation.
- `hnap_e4_reboot_test.py`: E4 reboot-related experiment; requires a device that has already been rebooted.

These are optional appendices, not additional vulnerability submissions. Some print session secrets, use multiple logins, change more settings, or require special timing. Read `experiments/README.md` before running any of them.

## Evidence

The three runs of 2026-12-17 are archived verbatim in `evidence/poc_run1.log` through `poc_run3.log`. Any further evidence must be sanitized terminal output, request/response excerpts, or screenshots; see `evidence/README.md` for the required evidence map and redaction rules. Do not add asserted-but-unobserved screenshots or logs.

## End-of-Life Notice

D-Link has declared this product end-of-life and no longer supports it:

https://supportannouncement.us.dlink.com/security/publication.aspx?name=SAP10397

This PoC is published to support vulnerability documentation, coordinated disclosure through VulDB, and assignment of a CVE record. It is for authorized security research. The default demonstration changes no persistent payload, starts no shell, and restores the configuration it temporarily modifies.

[TODO: Add the VulDB submission URL and CVE identifier after they are assigned.]
