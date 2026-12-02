# Biometric response routing and TWIC retry interoperability

## Reference-model validation

Run `make test`. The executable model in `scripts/biometric_recovery.py` and
`scripts/tests/test_biometric_recovery.py` exercises deterministic response routing,
single-operation key consumption, fresh authorized retrieval, and recovery.
Keys, credential identities, sensor outcomes, and retrieval callbacks are synthetic.
The model separates admission ACK, pending result, and delivery by protected
poll. It accepts the transport's protection verdict and replays only the latest
poll when the transport identifies a retransmission.

## Physical interoperability procedure

Use a PD advertising the requested off-card fingerprint capability, an ACU with
deployment keys for an OSDP 2.2 or 3.0 Secure Channel, and an authorized TWIC test credential and
TPK source. Select the TWIC application with Data Model `0x02`. Maintain that
presentation, application, and channel throughout each ordinary retry sequence.
Record protected command/reply identifiers, result codes, ordering, and sensor
operation counts. Keep keys and biometric data out of the evidence log.

1. **Failure and reload.** Disable automatic TPK retrieval for this case. Send
   PIVLOADTPK and wait for ACK. Request PIVBIOMATCH and supply a nonmatching live
   fingerprint. Expect an acceptance ACK followed by PIVBIOMATCHR `0x02`
   on a protected poll, with the loaded key cleared. Send a new
   PIVBIOMATCH without reloading: expect `0x07` before live comparison. Load the
   correct TPK again, wait for ACK, and repeat using a matching fingerprint.
   Expect `0x00` and the reference hash; complete ACU signature/identity validation.
2. **Timeout and reload.** Repeat step 1 with the sensor's acquisition/comparison
   deadline expiring. Expect PIVBIOMATCHR `0x01`; the no-reload retry returns
   `0x07`. Reload, wait for ACK, and verify a successful new operation. Exercise
   PIN verification timeout separately as `0x06` and card communication timeout
   as PIVERROR `0x0002`; each accepted failed operation clears its loaded key.
3. **Authorized retrieval.** Enable a permitted key source bound to the current
   credential. Repeat failed, timed-out, and successful attempts without ACU key
   loads. Verify a fresh retrieval for every attempt and correct credential
   binding. Make the source unavailable: expect `0x07` before live comparison.
4. **Cancellation and context changes.** With automatic retrieval disabled, test
   ABORT both while idle after loading and during an operation. Also test removal,
   application change, PIVMODE replacement, and channel loss/replacement. Verify
   zeroization through reader instrumentation. Re-establish the required context
   and attempt without loading: expect `0x07`. Fresh loading permits a new attempt.
   Test reset and tamper cleanup with the manufacturer's supported test hooks.
5. **Retransmission.** Use the transport harness to lose an ACK or completion
   response and retransmit within the valid OSDP sequence/session context. Expect
   replay of the original reply and exactly one sensor/matcher invocation.
   Once the next command advances the sequence, the previous poll is no longer
   eligible for replay. Test session loss before a pending result is delivered.
6. **Response selection.** Exercise unimplemented command (NAK `0x03`),
   unsupported modality (`0x07`), unsupported match mode (`0x09`),
   invalid parameters (PIVERROR `0x0005`), unsupported
   credential operation (`0x1020`), unmet credential security (`0x1023`), missing
   required VCI (`0x1025`), and malformed encrypted-reference framing (`0x1028`).
   Exercise PIN required/failed, removal, absent/unusable references, and failed
   decryption using their assigned PIVBIOMATCHR codes. Each accepted operation
   has one terminal outcome unless cancelled. A channel failure blocks card
   work, retrieval, and sensitive replies. Return PIVERROR `0x0006` only if the
   error itself can be sent with the required protection. Otherwise follow base
   OSDP channel failure handling.

## Evidence records

Report reference-model results separately from physical interoperability results.
A physical record identifies ACU/PD firmware, reader/interface, credential test
profile, enabled retrieval source, each scenario, expected/observed result,
zeroization and operation-count evidence, and pass/fail status.

This change supplies an executable reference model and this physical test
procedure. Physical interoperability results are recorded when the procedure is
run against an ACU, biometric PD, and TWIC test credential.
