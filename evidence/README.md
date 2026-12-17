# Evidence

## Main PoC evidence

Verified on 2026-12-17 against the FirmAE full-system QEMU emulation of D-Link DIR-868L B1 firmware 2.05WWB02. Environment: Python 3.10.12, requests 2.32.3, Linux host.

The consolidated public entry point `poc.py` was executed end-to-end three consecutive times (device freshly rebooted before the first run; no reboot between runs). All three runs printed `[VULNERABLE]`, confirmed the replayed `SetSysLogSettings` effect by read-back, restored the original settings, and exited with code 0:

- `poc_run1.log`
- `poc_run2.log`
- `poc_run3.log`

Each log contains the explicit replay marker, printed immediately before the replayed request is sent:

```text
[REPLAY] No new login, no re-authentication, no HMAC recalculation:
         resending the original HNAP_AUTH, ts, uid, SOAPAction, and body.
```

No login or re-authentication happens between that marker and the `[VULNERABLE]` read-back confirmation; the unchanged original request alone re-executed `SetSysLogSettings`.

Note on the laboratory password: the administrator password plays no role in the vulnerability. After the device reboot the administrator password was empty in this FirmAE QEMU emulation (`HNAP_PWD=""`; the earlier `test123` password did not survive the reboot in the laboratory environment). The empty password is a laboratory state of the emulation after reboot, not a prerequisite of the vulnerability. `HNAP_PWD` is used only once to establish the baseline session and issue the single request representing captured traffic; the replay itself needs no new login and no re-authentication. Any administrator password produces the same replay result.

## Redaction requirements

Remove or redact administrator passwords, LoginPassword values, Challenge values, PublicKey values, PrivateKey values, uid cookies, and HNAP_AUTH HMAC values before publication. This applies even when a session is expected to have expired.

Review packet captures and raw XML responses for other device or network identifiers. Preserve enough structure to show that replayed application headers and body are identical without publishing usable authentication secrets.

Distinguish historical experiment output from output of the consolidated public `poc.py`. Do not describe static inspection or Python compilation as device verification.
